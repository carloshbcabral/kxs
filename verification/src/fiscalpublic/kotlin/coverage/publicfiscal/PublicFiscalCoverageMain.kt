package coverage.publicfiscal

import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.NfeCancellationEvent
import kotlinxmlsigner.fiscal.NfeFiscalException
import kotlinxmlsigner.fiscal.NfeFiscalRejection
import kotlinxmlsigner.fiscal.NfeFiscalSignatures
import kotlinxmlsigner.fiscal.NfeOperation
import kotlinxmlsigner.qualification.xades.PublicFiscalSample
import kotlinxmlsigner.qualification.xades.publicFiscalSamples

private const val OVERSIZED_BATCH = 21
private const val OVERSIZED_CERTIFICATE_BYTES = 16_385
private const val RSA_TEST_KEY_BITS = 2_048

internal object PublicFiscalCoverageMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size >= 2) { "Expected a PKCS12 path and its password file" }
        val password =
            Files.readAllBytes(Paths.get(args[1]))
                .decodeToString()
                .trimEnd('\r', '\n')
                .toCharArray()
        try {
            val store = KeyStore.getInstance("PKCS12")
            Files.newInputStream(Paths.get(args[0])).use { store.load(it, password) }
            val alias = store.aliases().toList().single { store.isKeyEntry(it) }
            val certificate = store.getCertificate(alias)
            val keys = KeyPair(certificate.publicKey, store.getKey(alias, password) as PrivateKey)
            runBlocking {
                publicFiscalCoverage(certificate.encoded, keys).forEach {
                    System.out.println("PASS $it")
                }
            }
        } finally {
            password.fill('\u0000')
        }
    }
}

private suspend fun publicFiscalCoverage(
    certificate: ByteArray,
    keys: KeyPair,
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
): List<String> {
    val labels = mutableListOf<String>()
    val samples = publicFiscalSamples()
    val worker = WitnessDispatcher(Thread.currentThread(), dispatcher)
    val calls = FiscalCalls(NfeFiscalSignatures(workerDispatcher = worker), keys, certificate)
    val invoice = samples.first()
    val retainedSignatures = verifyOperations(calls, samples, labels)
    val signed = retainedSignatures.getValue(invoice.artifactName)
    check(worker.dispatched.get() && worker.offCallerThread.get() && !worker.onCallerThread.get())
    labels += "public-worker-dispatch"
    verifyOperationConstruction(samples, labels)
    verifyInputFailures(calls, invoice, labels)
    verifyBounds(calls, invoice, labels)
    verifyReferenceFailures(calls = calls, invoice = invoice, signed = signed, labels = labels)
    verifyKeyFailures(calls = calls, invoice = invoice, signed = signed, labels = labels)
    verifySnapshot(
        sample = invoice,
        signed = signed,
        certificate = certificate,
        dispatcher = dispatcher,
    )
    labels += "public-certificate-snapshot"
    verifyCancellation(
        sample = invoice,
        keys = keys,
        certificate = certificate,
        labels = labels,
        dispatcher = dispatcher,
    )
    return labels
}

private suspend fun verifyOperations(
    calls: FiscalCalls,
    samples: List<PublicFiscalSample>,
    labels: MutableList<String>,
): Map<String, String> {
    val retained = mutableMapOf<String, String>()
    for (sample in samples) {
        val signed = calls.sign(sample.xml, sample.operation)
        val verified = calls.verify(signed, sample.operation)
        check(verified.xml == signed)
        check(verified.targets.map { target -> target.referenceUri } == sample.references)
        retained[sample.artifactName] = signed
        labels += "public-operation-" + sample.artifactName
        if (sample.operation is NfeOperation.CancellationBatch) {
            check(sample.sourceEvents?.isEmpty() == true && sample.operation.events.size == 2)
            labels += "public-batch-list-snapshot"
            requireImmutableList(sample.operation.events)
            requireImmutableList(verified.targets)
            check(
                verified.targets.map(XmlSameDocumentReferenceTarget::referenceUri) ==
                    sample.references,
            )
            labels += "public-returned-lists-immutable"
        }
    }
    return retained
}

private fun verifyOperationConstruction(
    samples: List<PublicFiscalSample>,
    labels: MutableList<String>,
) {
    val operation =
        samples.map { it.operation }.filterIsInstance<NfeOperation.CancellationBatch>().single()
    val event: NfeCancellationEvent = operation.events.first()
    for ((name, events) in
        listOf("empty" to emptyList(), "oversized" to List(OVERSIZED_BATCH) { event })) {
        val failure = runCatching { NfeOperation.CancellationBatch(events) }.exceptionOrNull()
        check(failure is IllegalArgumentException)
        labels += "public-batch-$name"
    }
}

private suspend fun verifyInputFailures(
    calls: FiscalCalls,
    invoice: PublicFiscalSample,
    labels: MutableList<String>,
) {
    val identity = invoice.operation as NfeOperation.Invoice
    val wrongAccessKey =
        identity.accessKey.dropLast(1) + if (identity.accessKey.last() == '0') "1" else "0"
    for ((name, xml) in
        listOf("malformed" to "<NFe", "doctype" to "<!DOCTYPE NFe>" + invoice.xml)) {
        val failure =
            expectRejection(NfeFiscalRejection.XML) {
                calls.sign(xml, invoice.operation)
            }
        val xmlReason =
            if (name == "doctype") XmlRejection.DTD_FORBIDDEN else XmlRejection.MALFORMED_XML
        check(failure.xmlReason == xmlReason)
        labels += "public-xml-$name"
    }
    expectRejection(NfeFiscalRejection.INVALID_IDENTITY) {
        calls.sign(invoice.xml, NfeOperation.Invoice(wrongAccessKey, identity.model))
    }
    labels += "public-invalid-access-key"

    val unknownNamespace =
        invoice.xml.replace(
            oldValue = "http://www.portalfiscal.inf.br/nfe",
            newValue = "urn:fiscal-coverage",
        )
    expectRejection(NfeFiscalRejection.SIGNATURE_LAYOUT) {
        calls.sign(unknownNamespace, invoice.operation)
    }
    labels += "public-fiscal-namespace-required"

    expectRejection(NfeFiscalRejection.SIGNATURE_LAYOUT) {
        calls.verify(invoice.xml, invoice.operation)
    }
    labels += "public-unsigned-rejected"
}

private suspend fun verifyBounds(
    calls: FiscalCalls,
    invoice: PublicFiscalSample,
    labels: MutableList<String>,
) {
    val inputBound = NfeFiscalSignatures(xmlLimits = XmlLimits(maxInputBytes = 64))
    val inputFailure =
        expectRejection(NfeFiscalRejection.XML) {
            calls.withApi(inputBound).sign(invoice.xml, invoice.operation)
        }
    check(inputFailure.xmlReason == XmlRejection.INPUT_LIMIT)
    labels += "public-input-bound"

    val outputBound = NfeFiscalSignatures(xmlLimits = XmlLimits(maxOutputBytes = 0))
    expectRejection(NfeFiscalRejection.OUTPUT_LIMIT) {
        calls.withApi(outputBound).sign(invoice.xml, invoice.operation)
    }
    labels += "public-output-bound"
}

private suspend fun verifyReferenceFailures(
    calls: FiscalCalls,
    invoice: PublicFiscalSample,
    signed: String,
    labels: MutableList<String>,
) {
    val duplicateIds =
        invoice.xml.replaceFirst(
            oldValue = "</infNFe>",
            newValue =
                """<qualifyingNote Id="DuplicateTest"/><qualifyingNote Id="DuplicateTest"/></infNFe>""",
        )
    check(duplicateIds != invoice.xml)
    expectRejection(NfeFiscalRejection.REFERENCES) {
        calls.sign(duplicateIds, invoice.operation)
    }
    labels += "public-ambiguous-id-rejected"

    val altered =
        signed.replaceFirst(oldValue = "PRODUTO SINTETICO", newValue = "PRODUTO SINTETICO ALTERADO")
    check(altered != signed)
    expectRejection(NfeFiscalRejection.INTEGRITY) {
        calls.verify(altered, invoice.operation)
    }
    labels += "public-changed-content-rejected"
}

private suspend fun verifyKeyFailures(
    calls: FiscalCalls,
    invoice: PublicFiscalSample,
    signed: String,
    labels: MutableList<String>,
) {
    val certificate = calls.certificate
    val malformedCertificate = byteArrayOf(1, 2, 3)
    for ((name, invalid) in
        listOf(
            "empty" to byteArrayOf(),
            "oversized" to ByteArray(OVERSIZED_CERTIFICATE_BYTES),
            "der" to malformedCertificate,
        )) {
        expectRejection(NfeFiscalRejection.CERTIFICATE) {
            calls.sign(invoice.xml, invoice.operation, certificate = invalid)
        }
        labels += "public-certificate-$name"
    }

    val otherPin =
        certificate.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
    expectRejection(NfeFiscalRejection.CERTIFICATE_MISMATCH) {
        calls.verify(signed, invoice.operation, otherPin)
    }
    labels += "public-pin-mismatch"

    val wrongPublicKey =
        KeyPairGenerator.getInstance("RSA")
            .apply { initialize(RSA_TEST_KEY_BITS) }
            .generateKeyPair()
            .public
    expectRejection(NfeFiscalRejection.KEY) {
        calls.sign(invoice.xml, invoice.operation, publicKey = wrongPublicKey)
    }
    labels += "public-key-mismatch"

    val unsupportedPrivateKey =
        object : PrivateKey {
            override fun getAlgorithm(): String = "RSA"

            override fun getFormat(): String? = null

            override fun getEncoded(): ByteArray? = null
        }
    expectRejection(NfeFiscalRejection.PROVIDER) {
        calls.sign(invoice.xml, invoice.operation, privateKey = unsupportedPrivateKey)
    }
    labels += "public-unsupported-provider-key"

    val encoder = Base64.getEncoder()
    val oldCert = encoder.encodeToString(certificate)
    val invalidCert = byteArrayOf(1, 2, 3)
    check(oldCert in signed)
    val invalidCertXml =
        signed.replaceFirst(oldValue = oldCert, newValue = encoder.encodeToString(invalidCert))
    expectRejection(NfeFiscalRejection.CERTIFICATE) {
        calls.verify(invalidCertXml, invoice.operation, invalidCert)
    }
    labels += "public-pinned-invalid-embedded-der"

    val wireValue = signed.substringAfter("<SignatureValue>").substringBefore("</SignatureValue>")
    val bytes = Base64.getDecoder().decode(wireValue)
    val reduced = encoder.encodeToString(bytes.copyOf(bytes.size - 1))
    expectRejection(NfeFiscalRejection.KEY) {
        val shortened = signed.replaceFirst(oldValue = wireValue, newValue = reduced)
        calls.verify(shortened, invoice.operation)
    }
    labels += "public-invalid-signature-width"
}

private suspend fun verifySnapshot(
    sample: PublicFiscalSample,
    signed: String,
    certificate: ByteArray,
    dispatcher: CoroutineDispatcher,
) = coroutineScope {
    val gate = GatedDispatcher(dispatcher)
    val api = NfeFiscalSignatures(workerDispatcher = gate)
    val callerOwned = certificate.copyOf()
    val caller =
        async(start = CoroutineStart.UNDISPATCHED) {
            api.verifyIntegrity(signed, sample.operation, callerOwned)
        }
    try {
        check(!caller.isCompleted && gate.hasPendingWork())
        callerOwned.fill(0)
        gate.release()
        val result = caller.await()
        check(result.xml == signed && result.targets.map { it.referenceUri } == sample.references)
    } finally {
        caller.cancel()
        gate.release()
    }
}

private suspend fun verifyCancellation(
    sample: PublicFiscalSample,
    keys: KeyPair,
    certificate: ByteArray,
    labels: MutableList<String>,
    dispatcher: CoroutineDispatcher,
) = coroutineScope {
    val gate = GatedDispatcher(dispatcher)
    val calls = FiscalCalls(NfeFiscalSignatures(workerDispatcher = gate), keys, certificate)
    val reachedSign = AtomicBoolean()
    val completion = CompletableDeferred<Throwable?>()
    val before =
        launch(start = CoroutineStart.UNDISPATCHED) {
            currentCoroutineContext().cancel()
            reachedSign.set(true)
            calls.sign(sample.xml, sample.operation)
            error("Cancelled call returned an XML result")
        }
    before.invokeOnCompletion { completion.complete(it) }
    try {
        check(!gate.hasPendingWork())
        before.join()
        check(
            reachedSign.get() && before.isCancelled && completion.await() is CancellationException,
        )
        labels += "public-cancel-before-snapshot"
    } finally {
        before.cancel()
        gate.release()
    }

    val returned = AtomicBoolean()
    val during =
        launch(start = CoroutineStart.UNDISPATCHED) {
            calls.sign(sample.xml, sample.operation)
            returned.set(true)
        }
    try {
        check(!during.isCompleted && gate.hasPendingWork())
        during.cancel()
        gate.release()
        during.join()
        check(during.isCancelled && !returned.get())
        labels += "public-cancel-before-worker"
    } finally {
        during.cancel()
        gate.release()
    }
}

private suspend fun expectRejection(
    reason: NfeFiscalRejection,
    operation: suspend () -> Unit,
): NfeFiscalException {
    val failure =
        try {
            operation()
            error("Expected fiscal rejection $reason")
        } catch (rejected: NfeFiscalException) {
            rejected
        }
    check(failure.reason == reason && failure.cause == null) {
        "Expected fiscal rejection $reason, received " + failure.reason
    }
    return failure
}

private fun <T> requireImmutableList(list: List<T>) {
    val before = list.toList()
    // Invoke the Java List contract on the returned object, even for a Kotlin read-only view.
    val clear = List::class.java.getMethod("clear")
    val failure =
        try {
            clear.invoke(list)
            error("The returned list accepted clear")
        } catch (rejected: InvocationTargetException) {
            rejected.targetException
        }
    check(failure is UnsupportedOperationException)
    check(list == before)
}

private class WitnessDispatcher(
    private val caller: Thread,
    private val dispatcher: CoroutineDispatcher,
) : CoroutineDispatcher() {
    val dispatched = AtomicBoolean()
    val offCallerThread = AtomicBoolean()
    val onCallerThread = AtomicBoolean()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        dispatched.set(true)
        dispatcher.dispatch(context) {
            if (Thread.currentThread() === caller) {
                onCallerThread.set(true)
            } else {
                offCallerThread.set(true)
            }
            block.run()
        }
    }
}

private class GatedDispatcher(private val dispatcher: CoroutineDispatcher) : CoroutineDispatcher() {
    private val pending = AtomicReference<DispatchedWork>()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        check(pending.compareAndSet(null, DispatchedWork(context, block)))
    }

    fun hasPendingWork(): Boolean = pending.get() != null

    fun release() {
        val work = pending.getAndSet(null) ?: return
        dispatcher.dispatch(work.context, work.block)
    }
}

private class FiscalCalls(
    private val api: NfeFiscalSignatures,
    private val keys: KeyPair,
    val certificate: ByteArray,
) {
    suspend fun sign(
        xml: String,
        operation: NfeOperation,
        privateKey: PrivateKey = keys.private,
        publicKey: PublicKey = keys.public,
        certificate: ByteArray = this.certificate,
    ): String =
        api.sign(
            xml = xml,
            operation = operation,
            privateKey = privateKey,
            publicKey = publicKey,
            certificate = certificate,
        )

    suspend fun verify(xml: String, operation: NfeOperation, pin: ByteArray = certificate) =
        api.verifyIntegrity(xml, operation, pin)

    fun withApi(api: NfeFiscalSignatures): FiscalCalls = FiscalCalls(api, keys, certificate)
}

private data class DispatchedWork(val context: CoroutineContext, val block: Runnable)
