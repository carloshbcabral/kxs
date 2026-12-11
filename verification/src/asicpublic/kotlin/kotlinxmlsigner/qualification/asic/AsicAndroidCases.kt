package kotlinxmlsigner.qualification.asic

import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.AsicPackageKind
import kotlinxmlsigner.AsicPackageLimits
import kotlinxmlsigner.AsicPackageOpenException
import kotlinxmlsigner.AsicPackageOpenRejection
import kotlinxmlsigner.AsicPackageVerificationLimits
import kotlinxmlsigner.AsicPackageVerifier
import kotlinxmlsigner.AsicSignatureLocation
import kotlinxmlsigner.AsicVerificationMode
import kotlinxmlsigner.AsicVerificationRejection
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.qualification.asicfixture.AsicPublicFixtures
import kotlinxmlsigner.qualification.asicfixture.BROKEN_DOCUMENT
import kotlinxmlsigner.qualification.asicfixture.FIRST_PART
import kotlinxmlsigner.qualification.asicfixture.FIRST_TEXT
import kotlinxmlsigner.qualification.asicfixture.SECOND_PART
import kotlinxmlsigner.qualification.asicfixture.SECOND_TEXT
import kotlinxmlsigner.qualification.asicfixture.SIGNATURE_DOCUMENT
import kotlinxmlsigner.qualification.asicfixture.SIMPLE_PART
import kotlinxmlsigner.qualification.asicfixture.SIMPLE_TEXT
import kotlinxmlsigner.qualification.asicfixture.THIRD_PART

private val first = AsicSignatureLocation(SIGNATURE_DOCUMENT, signatureIndex = 0)
private val second = AsicSignatureLocation(SIGNATURE_DOCUMENT, signatureIndex = 1)
private val third = AsicSignatureLocation(SIGNATURE_DOCUMENT, signatureIndex = 2)

internal class AsicAndroidCases(
    private val readAsset: (String) -> ByteArray,
    private val report: (String) -> Unit,
) {
    fun run(directory: File) {
        AsicPublicFixtures(directory, readAsset).use { fixtures ->
            runBlocking {
                simpleCases(fixtures)
                extendedCases(fixtures)
                profileCases(fixtures)
                operationCases(fixtures)
            }
            cancellationCase(fixtures)
        }
    }

    private suspend fun simpleCases(fixtures: AsicPublicFixtures) {
        Executors.newSingleThreadExecutor().asCoroutineDispatcher().use { io ->
            Executors.newSingleThreadExecutor().asCoroutineDispatcher().use { worker ->
                snapshotCase(
                    fixtures,
                    io = RecordingDispatcher(io),
                    cpu = RecordingDispatcher(worker),
                )
            }
        }
        observe("P02 incorrect caller key gives an integrity mismatch") {
            val opened = AsicPackageVerifier().open(fixtures.simple(), AsicPackageKind.SIMPLE)
            val result = opened.verify(fixtures.secondKey)
            val signature = result.signatures.single()
            check(
                signature.integrity == XmlSignatureCheckState.INVALID && signature.content == null,
            )
            check(signature.rejection == AsicVerificationRejection.SIGNATURE_VALUE_MISMATCH)
            check(
                result.coveredPayloads.isEmpty() && result.uncoveredPayloads == listOf(SIMPLE_PART),
            )
        }
    }

    private suspend fun snapshotCase(
        fixtures: AsicPublicFixtures,
        io: RecordingDispatcher,
        cpu: RecordingDispatcher,
    ) {
        observe("P01 owned File admission and distinct borrowed dispatchers") {
            val verifier = AsicPackageVerifier(ioDispatcher = io, verificationDispatcher = cpu)
            val file = fixtures.simple()
            val opened = verifier.open(file, AsicPackageKind.SIMPLE)
            check(io.dispatches.get() > 0 && cpu.dispatches.get() == 0)
            check(
                opened.kind == AsicPackageKind.SIMPLE &&
                    opened.payloadNames() == listOf(SIMPLE_PART),
            )
            check(opened.signatureDocumentNames() == listOf(SIGNATURE_DOCUMENT))
            file.writeText("Source fixture replaced after opening")
            val result = opened.verify(fixtures.firstKey, AsicVerificationMode.BASELINE_LAYOUT)
            val signature = result.signatures.single()
            check(cpu.dispatches.get() > 0 && signature.location == first)
            check(
                signature.integrity == XmlSignatureCheckState.VALID && signature.rejection == null,
            )
            check(signature.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
            check(signature.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
            val content = checkNotNull(signature.content)
            check(content.references.single().partName == SIMPLE_PART)
            val owned = checkNotNull(content.copyWholePayload(SIMPLE_PART))
            check(owned.decodeToString() == SIMPLE_TEXT)
            owned.fill(0)
            check(content.copyWholePayload(SIMPLE_PART)?.decodeToString() == SIMPLE_TEXT)
            check(content.copyWholePayload("/$SIMPLE_PART") == null)
        }
    }

    private suspend fun extendedCases(fixtures: AsicPublicFixtures) {
        val opened = AsicPackageVerifier().open(fixtures.extended(), AsicPackageKind.EXTENDED)
        observe("P03 independently configured sibling keys preserve exact per-signature coverage") {
            val result =
                opened.verify(mapOf(first to fixtures.firstKey, second to fixtures.secondKey))
            check(result.signatures.map { it.location } == listOf(first, second, third))
            check(result.coveredPayloads == listOf(FIRST_PART, SECOND_PART))
            check(result.uncoveredPayloads == listOf(THIRD_PART))
            val firstContent = checkNotNull(result.signatures[0].content)
            val secondContent = checkNotNull(result.signatures[1].content)
            check(firstContent.copyWholePayload(FIRST_PART)?.decodeToString() == FIRST_TEXT)
            check(secondContent.copyWholePayload(SECOND_PART)?.decodeToString() == SECOND_TEXT)
            check(firstContent.copyWholePayload(SECOND_PART) == null)
            check(secondContent.copyWholePayload(FIRST_PART) == null)
            val absent = result.signatures.last()
            check(
                absent.integrity == XmlSignatureCheckState.NOT_EVALUATED && absent.content == null,
            )
            check(absent.rejection == AsicVerificationRejection.NO_CONFIGURED_KEY)
        }
        observe("P04 key lookup uses an exact signature document path") {
            val alternate =
                AsicSignatureLocation(
                    documentPath = SIGNATURE_DOCUMENT.lowercase(),
                    signatureIndex = first.signatureIndex,
                )
            val result =
                opened.verify(mapOf(alternate to fixtures.firstKey, second to fixtures.secondKey))
            check(
                result.signatures.first().rejection == AsicVerificationRejection.NO_CONFIGURED_KEY,
            )
            check(result.coveredPayloads == listOf(SECOND_PART))
            check(result.uncoveredPayloads == listOf(FIRST_PART, THIRD_PART))
        }
    }

    private suspend fun profileCases(fixtures: AsicPublicFixtures) {
        observe(
            "P05 general E Manifest yields nested reference indices and baseline-layout rejection",
        ) {
            val opened =
                AsicPackageVerifier().open(fixtures.withManifest(), AsicPackageKind.EXTENDED)
            val general = opened.verify(fixtures.firstKey)
            val content = checkNotNull(general.signatures.single().content)
            check(
                content.references.map { it.referenceIndices } ==
                    listOf(listOf(0, 0), listOf(0, 1)),
            )
            check(content.copyWholePayload(FIRST_PART)?.decodeToString() == FIRST_TEXT)
            val baseline = opened.verify(fixtures.firstKey, AsicVerificationMode.BASELINE_LAYOUT)
            check(
                baseline.signatures.single().rejection ==
                    AsicVerificationRejection.UNSUPPORTED_REFERENCE,
            )
            check(baseline.coveredPayloads.isEmpty())
        }
        observe("P06 rejected document remains distinct from a valid sibling document") {
            val opened =
                AsicPackageVerifier()
                    .open(fixtures.withRejectedDocument(), AsicPackageKind.EXTENDED)
            val result = opened.verify(fixtures.firstKey)
            val document = result.rejectedDocuments.single()
            check(document.documentPath == BROKEN_DOCUMENT && document.xmlFailure != null)
            check(document.rejection == AsicVerificationRejection.SIGNATURE_DOCUMENT_REJECTED)
            check(result.signatures.single().integrity == XmlSignatureCheckState.VALID)
            check(result.coveredPayloads == listOf(SECOND_PART))
        }
    }

    private suspend fun operationCases(fixtures: AsicPublicFixtures) {
        observe("P07 archive limit gives sanitized typed admission failure") {
            val verifier = AsicPackageVerifier(limits = AsicPackageLimits(maxArchiveBytes = 1))
            val file = fixtures.simple()
            val failure =
                try {
                    verifier.open(file, AsicPackageKind.SIMPLE)
                    error("Expected archive budget rejection")
                } catch (expected: AsicPackageOpenException) {
                    expected
                }
            check(failure.reason == AsicPackageOpenRejection.RESOURCE_LIMIT)
            check(failure.cause == null && failure.message?.contains(file.name) == false)
        }
        observe("P08 global signature and assignment limits return no partial result") {
            val verifier =
                AsicPackageVerifier(
                    verificationLimits = AsicPackageVerificationLimits(maxSignatures = 1),
                )
            val opened = verifier.open(fixtures.extended(), AsicPackageKind.EXTENDED)
            val key = fixtures.firstKey
            for (result in
                listOf(opened.verify(key), opened.verify(mapOf(first to key, second to key)))) {
                check(result.rejection == AsicVerificationRejection.RESOURCE_LIMIT)
                check(result.signatures.isEmpty() && result.coveredPayloads.isEmpty())
            }
        }
    }

    private fun cancellationCase(fixtures: AsicPublicFixtures) {
        val file = fixtures.simple()
        val job = Job()
        job.cancel()
        val failure = runCatching {
            runBlocking {
                withContext(job) { AsicPackageVerifier().open(file, AsicPackageKind.SIMPLE) }
            }
        }
            .exceptionOrNull()
        check(failure is CancellationException)
        report("PASS P09 coroutine cancellation propagates before work")
    }

    private suspend fun observe(label: String, check: suspend () -> Unit) {
        check()
        report("PASS $label")
    }
}

private class RecordingDispatcher(private val delegate: CoroutineDispatcher) :
    CoroutineDispatcher() {
    val dispatches = AtomicInteger()

    override fun dispatch(context: CoroutineContext, block: Runnable) {
        dispatches.incrementAndGet()
        delegate.dispatch(context, block)
    }
}
