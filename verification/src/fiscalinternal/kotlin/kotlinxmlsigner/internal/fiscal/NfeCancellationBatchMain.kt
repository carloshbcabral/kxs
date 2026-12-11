package kotlinxmlsigner.internal.fiscal

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.util.concurrent.CancellationException
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded

internal class NfeCancellationBatchMain(
    val identities: List<NfeCancellationIdentity>,
    val events: List<String>,
) {
    fun envelope(children: List<String> = events): String =
        """<envEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote>${children.joinToString("")}</envEvento>"""
}

internal fun cancellationBatchFixture(count: Int): NfeCancellationBatchMain {
    val identities =
        (1..count).map { number ->
            val model = if (number % 2 == 0) NfeDocumentModel.NFCE else NfeDocumentModel.NFE
            val invoiceNumber = number.toString().padStart(9, '0')
            val body = "35261100000000000000${model.wireCode}001${invoiceNumber}112345678"
            val sum =
                body.reversed().withIndex().sumOf { (index, char) ->
                    (char - '0') * (2 + index % 8)
                }
            val checkDigit = (11 - sum % 11).takeIf { it < 10 } ?: 0
            NfeCancellationIdentity(body + checkDigit, model, 1)
        }
    val events = identities.mapIndexed { index, identity ->
        val key = identity.accessKey
        """<evento versao="1.00"><infEvento Id="ID110111${key}01"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>00000000000000</CNPJ><chNFe>$key</chNFe><dhEvento>2026-11-21T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Justificativa sintetica para evento ${index + 1}</xJust></detEvento></infEvento></evento>"""
    }
    return NfeCancellationBatchMain(identities, events)
}

internal fun exerciseCancellationBatches(
    certificate: ByteArray,
    keys: KeyPair,
    capture: (Int, String) -> Unit,
): List<String> = CancellationBatchCases(certificate, keys, capture).run()

private class CancellationBatchCases(
    private val certificate: ByteArray,
    private val keys: KeyPair,
    private val capture: (Int, String) -> Unit,
) {
    private val limits = XmlLimits()
    private val labels = mutableListOf<String>()

    private fun create(xml: String, expected: List<NfeCancellationIdentity>): String =
        NfeDocumentSigning.create(
            xml = xml,
            batch = NfeCancellationBatch(expected),
            credentials = NfeSigningCredentials(certificate, keys),
            limits = limits,
        ) {}

    private fun verify(xml: String, expected: List<NfeCancellationIdentity>): List<String> =
        NfePinnedIntegrity.verify(
                xml = xml,
                batch = NfeCancellationBatch(expected),
                pinnedCertificate = certificate,
                limits = limits,
            ) {}
            .map { it.referenceUri }

    fun run(): List<String> {
        for (count in listOf(1, 2, MAXIMUM_BATCH_SIZE)) {
            val fixture = cancellationBatchFixture(count)
            val signed = create(fixture.envelope(), fixture.identities)
            val expected = fixture.identities.map { "#ID110111${it.accessKey}01" }
            check(verify(signed, fixture.identities) == expected)
            capture(count, signed)
            labels.add("BATCH_${count}_SIGNED")
            when (count) {
                1 -> {
                    checkSingular(fixture, signed)
                }
                2 -> {
                    checkSignaturePlacement(fixture, signed)
                    checkCallerIdentities(fixture)
                }
                MAXIMUM_BATCH_SIZE -> {
                    checkFullBatch(fixture, signed)
                    checkCancellation(fixture)
                }
            }
        }
        checkEmptyBatch()
        return labels
    }

    private fun checkSingular(fixture: NfeCancellationBatchMain, signed: String) {
        val singular = NfeFiscalRequest.Cancellation(fixture.identities.single())
        check(
            NfeDocumentSigning.create(
                xml = fixture.envelope(),
                request = singular,
                credentials = NfeSigningCredentials(certificate, keys),
                limits = limits,
            ) {} == signed,
        )
        labels.add("SINGLE_EVENT_BYTES_IDENTICAL")
    }

    private fun checkSignaturePlacement(fixture: NfeCancellationBatchMain, signed: String) {
        val firstStart = signed.indexOf("<Signature ")
        val firstEnd = signed.indexOf(SIGNATURE_CLOSE, firstStart) + SIGNATURE_CLOSE.length
        val secondStart = signed.indexOf("<Signature ", firstEnd)
        val secondEnd = signed.indexOf(SIGNATURE_CLOSE, secondStart) + SIGNATURE_CLOSE.length
        check(
            firstStart >= 0 &&
                firstEnd > firstStart &&
                secondStart > firstEnd &&
                secondEnd > secondStart,
        )
        val first = signed.substring(startIndex = firstStart, endIndex = firstEnd)
        val second = signed.substring(startIndex = secondStart, endIndex = secondEnd)
        val relocated =
            signed.substring(startIndex = 0, endIndex = firstStart) +
                second +
                signed.substring(startIndex = firstEnd, endIndex = secondStart) +
                first +
                signed.substring(secondEnd)
        val reference = runCatching { verify(relocated, fixture.identities) }.exceptionOrNull()
        check(
            reference is NfeSignatureLayoutException &&
                reference.reason == NfeSignatureLayoutRejection.REFERENCE,
        )
        labels.add("SWAPPED_SIGNATURES_REJECTED")
        val partial = signed.removeRange(startIndex = secondStart, endIndex = secondEnd)
        val missing = runCatching { verify(partial, fixture.identities) }.exceptionOrNull()
        check(
            missing is NfeWireException && missing.reason == NfeWireRejection.SIGNATURE_POSITION,
        )
        val preexisting = runCatching { create(partial, fixture.identities) }.exceptionOrNull()
        check(
            preexisting is NfeWireException &&
                preexisting.reason == NfeWireRejection.SIGNATURE_POSITION,
        )
        labels.add("PARTIALLY_SIGNED_REJECTED")
    }

    private fun checkCallerIdentities(fixture: NfeCancellationBatchMain) {
        val wrongOrder = runCatching {
            create(fixture.envelope(), fixture.identities.reversed())
        }
            .exceptionOrNull()
        check(
            wrongOrder is NfeCancellationException &&
                wrongOrder.reason == NfeCancellationRejection.EVENT_IDENTITY,
        )
        labels.add("REVERSED_CALLER_ORDER_REJECTED")
        val repeatedExpectation = runCatching {
            create(fixture.envelope(), List(2) { fixture.identities.first() })
        }
            .exceptionOrNull()
        check(
            repeatedExpectation is NfeCancellationException &&
                repeatedExpectation.reason == NfeCancellationRejection.CALLER_IDENTITY,
        )
        labels.add("REPEATED_CALLER_ID_REJECTED")
        val repeatedEvent = runCatching {
            create(fixture.envelope(List(2) { fixture.events.first() }), fixture.identities)
        }
            .exceptionOrNull()
        check(
            repeatedEvent is NfeCancellationException &&
                repeatedEvent.reason == NfeCancellationRejection.EVENT_IDENTITY,
        )
        labels.add("REPEATED_XML_EVENT_REJECTED")
    }

    private fun checkFullBatch(fixture: NfeCancellationBatchMain, signed: String) {
        val changed =
            signed.replace(
                oldValue = "Justificativa sintetica para evento 10<",
                newValue = "Justificativa sintetica alterada<",
            )
        check(changed != signed)
        val digest = runCatching { verify(changed, fixture.identities) }.exceptionOrNull()
        check(
            digest is NfeIntegrityException &&
                digest.reason == NfeIntegrityRejection.DIGEST_MISMATCH,
        )
        labels.add("MIDDLE_EVENT_TAMPER_REJECTED")
        val failure = runCatching {
            NfeDocumentSigning.create(
                xml = fixture.envelope(),
                batch = NfeCancellationBatch(fixture.identities),
                credentials = NfeSigningCredentials(certificate, keys),
                limits = XmlLimits(maxOutputBytes = LIMITED_OUTPUT_BYTES),
            ) {}
        }
            .exceptionOrNull()
        check(failure is CanonicalOutputLimitExceeded)
        labels.add("BATCH_OUTPUT_LIMIT")
        val cap = cancellationBatchFixture(21)
        val oversized = runCatching { create(cap.envelope(), cap.identities) }.exceptionOrNull()
        check(
            oversized is NfeCancellationException &&
                oversized.reason == NfeCancellationRejection.CALLER_IDENTITY,
        )
        val extraEvent = runCatching {
            create(cap.envelope(), fixture.identities)
        }
            .exceptionOrNull()
        check(
            extraEvent is NfeCancellationException &&
                extraEvent.reason == NfeCancellationRejection.LAYOUT,
        )
        labels.add("TWENTY_ONE_EVENTS_REJECTED")
    }

    private fun checkCancellation(fixture: NfeCancellationBatchMain) {
        val stop = CancellationException("batch control")
        var passes = 0
        val cancelled = runCatching {
            NfeDocumentSigning.create(
                xml = fixture.envelope(),
                batch = NfeCancellationBatch(fixture.identities),
                credentials = NfeSigningCredentials(certificate, keys),
                limits = limits,
            ) {
                if (++passes == CANCELLATION_CHECKPOINT) throw stop
            }
        }
            .exceptionOrNull()
        check(cancelled === stop)
        labels.add("CANCELLATION_PROPAGATED")
    }

    private fun checkEmptyBatch() {
        val none = cancellationBatchFixture(0)
        val empty = runCatching { create(none.envelope(), none.identities) }.exceptionOrNull()
        check(
            empty is NfeCancellationException &&
                empty.reason == NfeCancellationRejection.CALLER_IDENTITY,
        )
        labels.add("EMPTY_BATCH_REJECTED")
    }
}

private const val MAXIMUM_BATCH_SIZE = 20
private const val SIGNATURE_CLOSE = "</Signature>"
private const val LIMITED_OUTPUT_BYTES = 10_000
private const val CANCELLATION_CHECKPOINT = 500

internal fun replayPreviousFiscal(args: Array<String>) {
    val expectedArguments = 5
    val requestsOutput = 3
    val ordinaryBaseline = 4
    require(args.size == expectedArguments)
    replayPreviousRequests(arrayOf(args[0], args[1], args[requestsOutput], args[ordinaryBaseline]))
    val password =
        Files.readAllBytes(Paths.get(args[1])).decodeToString().trimEnd('\r', '\n').toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(Paths.get(args[0])).use { store.load(it, password) }
        val alias = store.aliases().toList().single { store.isKeyEntry(it) }
        val cert = store.getCertificate(alias)
        val keys = KeyPair(cert.publicKey, store.getKey(alias, password) as PrivateKey)
        val output = Paths.get(args[2])
        exerciseCancellationBatches(cert.encoded, keys) { count, signed ->
                Files.write(output.resolve("batch-$count.xml"), signed.encodeToByteArray())
            }
            .forEach(System.out::println)
    } finally {
        password.fill('\u0000')
    }
}
