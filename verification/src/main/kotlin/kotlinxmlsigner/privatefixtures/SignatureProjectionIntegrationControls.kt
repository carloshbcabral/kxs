package kotlinxmlsigner.privatefixtures

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionReceipt
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

private const val INTEGRATION_CASE_COUNT: Int = 4
private const val INTEGRATION_INPUT_BYTES: Long = 8_388_608
private const val INTEGRATION_PUBLIC_KEY_FILE: String = "inputs/fixtures/A2048.public.x509"
private const val INTEGRATION_BAD_DIGEST_CASE: String = "I003"
private const val INTEGRATION_MATRIX: String = "signature-projection-integration-supplement-v1"
private const val INTEGRATION_MATRIX_SHA256: String =
    "5cfd9bb0e3fa08a8b3affe2b0ba3d7869f1c3bf96b3ff8952f3150a3427c1f71"

private data class IntegrationCase(
    val id: String,
    val source: String,
    val key: String,
    val signature: SignatureCheckState,
    val reference: SignatureCheckState,
    val digestCalls: Int,
    val isNativeResult: Boolean,
    val hasReceipt: Boolean,
)

private data class IntegrationObservation(val isPassed: Boolean, val json: String)

private fun integrationCases(): List<IntegrationCase> =
    listOf(
        IntegrationCase(
            id = "I001",
            source = "inputs/fixtures/BASE_A2048/source.xml",
            key = "inputs/fixtures/B2048.public.x509",
            signature = SignatureCheckState.INVALID,
            reference = SignatureCheckState.NOT_EVALUATED,
            digestCalls = 0,
            isNativeResult = false,
            hasReceipt = false,
        ),
        IntegrationCase(
            id = "I002",
            source = "controls/supplement/BASE_A2048-bitflip.xml",
            key = INTEGRATION_PUBLIC_KEY_FILE,
            signature = SignatureCheckState.INVALID,
            reference = SignatureCheckState.NOT_EVALUATED,
            digestCalls = 0,
            isNativeResult = false,
            hasReceipt = false,
        ),
        IntegrationCase(
            id = INTEGRATION_BAD_DIGEST_CASE,
            source = "inputs/fixtures/XV012_BAD_DIGEST/source.xml",
            key = INTEGRATION_PUBLIC_KEY_FILE,
            signature = SignatureCheckState.VALID,
            reference = SignatureCheckState.INVALID,
            digestCalls = 1,
            isNativeResult = true,
            hasReceipt = false,
        ),
        IntegrationCase(
            id = "I004",
            source = "inputs/fixtures/BASE_A2048/source.xml",
            key = INTEGRATION_PUBLIC_KEY_FILE,
            signature = SignatureCheckState.VALID,
            reference = SignatureCheckState.VALID,
            digestCalls = 1,
            isNativeResult = true,
            hasReceipt = true,
        ),
    )

private data class IntegrationSource(
    val snapshot: XmlSnapshot,
    val target: XmlNodeKey,
    val signature: XmlNodeKey,
    val xml: String,
    val work: XmlSelectionWork,
)

private data class PreparedIntegration(
    val case: IntegrationCase,
    val source: IntegrationSource,
    val crypto: IntegrationCrypto,
    val projection: SignatureProjectionRequest,
    val key: PublicKey,
)

private class IntegrationCrypto(
    private val delegate: SignatureCrypto,
    private val expectedSignedInfo: ByteArray,
    private val expectedReference: ByteArray,
) : SignatureCrypto {
    var verifyCalls: Int = 0
        private set

    var digestCalls: Int = 0
        private set

    var isNativeResult: Boolean? = null
        private set

    override fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(method == SignatureMethod.RSA_SHA256)
        verifyCalls++
        check(MessageDigest.isEqual(expectedSignedInfo, signedInfo)) {
            "Independent SignedInfo receipt differs."
        }
        return delegate
            .verify(
                key = key,
                signedInfo = signedInfo,
                signatureValue = signatureValue,
                method = method,
            )
            .also { result -> isNativeResult = result }
    }

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        digestCalls++
        check(MessageDigest.isEqual(expectedReference, canonicalBytes)) {
            "Independent reference receipt differs."
        }
        return delegate.digest(canonicalBytes)
    }
}

private fun integrationInput(project: Path, relative: String): ByteArray {
    val input = project.resolve(relative).normalize()
    require(input.startsWith(project) && Files.size(input) <= INTEGRATION_INPUT_BYTES) {
        "Input is outside the fixed private corpus or byte cap."
    }
    return Files.readAllBytes(input)
}

private fun idPolicy(work: XmlSelectionWork): XmlIdPolicy =
    XmlIdPolicy(
        registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
        limits = work.limits,
        checkpoint = work.checkpoint,
    )

private fun expectForeignReceipt(action: () -> Unit) {
    try {
        action()
    } catch (failure: XmlReferenceException) {
        check(failure.reason == XmlReferenceRejection.FOREIGN_SNAPSHOT)
        check(failure.message == "XML reference rejected: FOREIGN_SNAPSHOT.")
        check(failure.cause == null && failure.suppressed.isEmpty())
        return
    }
    error("Foreign snapshot acquired authority from matching source bytes/path.")
}

private fun assertOwnedReceipt(
    receipt: CanonicalProjectionReceipt,
    source: IntegrationSource,
) {
    val snapshot = source.snapshot
    val target = source.target
    val signature = source.signature
    val xml = source.xml
    val work = source.work
    val root = receipt.root ?: error("Completed projection root missing.")
    check(root.observedSource == target)
    check(root.name.namespaceUri == "urn:payload" && root.name.localName == "Payload")
    check(receipt.element(target) == root && receipt.hasNode(target))
    check(receipt.hasNode(snapshot.elementAtPath(listOf(0, 0), work.checkpoint)))
    check(!receipt.hasNode(signature))
    val sibling = snapshot.findId("p2") ?: error("Frozen unsigned sibling missing.")
    check(!receipt.hasNode(sibling))
    val foreign =
        XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy(work), limits = XmlLimits(), work = work)
    val foreignTarget = foreign.findId("p1") ?: error("Foreign control target missing.")
    expectForeignReceipt { receipt.element(foreignTarget) }
    expectForeignReceipt { receipt.hasNode(foreignTarget) }
}

private suspend fun prepareIntegration(project: Path, case: IntegrationCase): PreparedIntegration {
    val context = currentCoroutineContext()
    val work =
        XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = { context.ensureActive() })
    val xml = String(integrationInput(project, case.source), StandardCharsets.UTF_8)
    val key =
        KeyFactory.getInstance("RSA")
            .generatePublic(
                X509EncodedKeySpec(integrationInput(project, case.key)),
            )
    val snapshot =
        XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy(work), limits = XmlLimits(), work = work)
    val signature = snapshot.findId("sig1") ?: error("Frozen Signature missing.")
    check(snapshot.record(signature).parent == snapshot.rootKey) {
        "Frozen Signature is not a direct child of the original root."
    }
    val target = snapshot.findId("p1") ?: error("Frozen target missing.")
    val origin = if (case.id == INTEGRATION_BAD_DIGEST_CASE) "XV012_BAD_DIGEST" else "BASE_A2048"
    val referenceName =
        if (case.id == INTEGRATION_BAD_DIGEST_CASE) {
            "reference-0.origin-input.c14n"
        } else {
            "reference-0.c14n"
        }
    val crypto =
        IntegrationCrypto(
            delegate =
                JcaSignatureCrypto(rsaPolicy = SignatureRsaPolicy(), checkpoint = work.checkpoint),
            expectedSignedInfo =
                integrationInput(project, "inputs/fixtures/$origin/signedinfo.c14n"),
            expectedReference = integrationInput(project, "inputs/fixtures/$origin/$referenceName"),
        )
    val source =
        IntegrationSource(
            snapshot = snapshot,
            target = target,
            signature = signature,
            xml = xml,
            work = work,
        )
    return PreparedIntegration(
        case = case,
        source = source,
        crypto = crypto,
        projection = integrationProjection(target = target, work = work),
        key = key,
    )
}

private fun integrationProjection(
    target: XmlNodeKey,
    work: XmlSelectionWork,
): SignatureProjectionRequest =
    SignatureProjectionRequest(
        target = target,
        referenceIndex = 0,
        budget =
            CanonicalProjectionBudget(
                limits =
                    CanonicalProjectionLimits(
                        maxEvents = 100_000,
                        maxTextCharacters = 1_048_576,
                        maxWork = 4_000_000,
                    ),
                checkpoint = work.checkpoint,
            ),
    )

private fun verifyIntegration(prepared: PreparedIntegration): IntegrationObservation {
    val case = prepared.case
    val source = prepared.source
    val snapshot = source.snapshot
    val signature = source.signature
    val work = source.work
    val crypto = prepared.crypto
    val projection = prepared.projection
    val key = prepared.key
    val result =
        SignatureVerificationEngine(
                tree = SignatureTree(snapshot = snapshot, work = work),
                limits = SignatureOperationLimits(),
                xmlOutputLimit = XmlLimits().maxOutputBytes,
                crypto = crypto,
                projection = projection,
            )
            .verify(signature = signature, key = key)
    check(crypto.verifyCalls == 1 && crypto.isNativeResult == case.isNativeResult)
    val isNativeResult = checkNotNull(crypto.isNativeResult)
    check(crypto.digestCalls == case.digestCalls)
    check(result.signatureState == case.signature)
    check(
        result.integrityState ==
            if (case.id == "I004") SignatureCheckState.VALID else SignatureCheckState.INVALID,
    )
    val reference = result.references.single()
    check(reference.state == case.reference && reference.failure == null)
    check((reference.projection != null) == case.hasReceipt)
    if (case.hasReceipt) {
        val receipt = reference.projection ?: error("Matched reference receipt missing.")
        assertOwnedReceipt(
            receipt = receipt,
            source = source,
        )
    }
    return IntegrationObservation(
        isPassed = true,
        json =
            """{"id":"${case.id}","status":"PASS","signature":"${result.signatureState}","reference":"${reference.state}","integrity":"${result.integrityState}","projectionPresent":${reference.projection != null},"nativeJcaVerifyResult":${isNativeResult},"cryptoVerifyCalls":${crypto.verifyCalls},"cryptoDigestCalls":${crypto.digestCalls},"sourceBoundReceiptChecked":${case.hasReceipt}}""",
    )
}

private suspend fun runIntegration(project: Path, case: IntegrationCase): IntegrationObservation {
    val prepared = prepareIntegration(project = project, case = case)
    return try {
        verifyIntegration(prepared)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: SignatureOperationException) {
        val status =
            if (failure.reason == SignatureRejection.ALGORITHM_UNAVAILABLE) {
                "UNAVAILABLE"
            } else {
                "FAIL"
            }
        IntegrationObservation(
            isPassed = false,
            json = """{"id":"${case.id}","status":"$status","reason":"${failure.reason}"}""",
        )
    } catch (_: Exception) {
        IntegrationObservation(
            isPassed = false,
            json =
                """{"id":"${case.id}","status":"FAIL","reason":"INTEGRATION_ASSERTION_OR_INPUT_FAILURE"}""",
        )
    }
}

private suspend fun observeIntegrationCases(
    project: Path,
    cases: List<IntegrationCase>,
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
): List<IntegrationObservation> =
    withContext(workerDispatcher) {
        cases.map { case -> runIntegration(project = project, case = case) }
    }

/** Four real-JCA integration controls; no sum with the full144 or other private populations. */
internal object SignatureProjectionIntegrationControls {
    @JvmStatic
    fun main(arguments: Array<String>) = runBlocking {
        require(arguments.size == 1)
        val project = Path.of(arguments.single()).toAbsolutePath().normalize()
        val cases = integrationCases().toList()
        check(
            cases.map { case -> case.id } ==
                listOf("I001", "I002", INTEGRATION_BAD_DIGEST_CASE, "I004"),
        )
        val rows = observeIntegrationCases(project = project, cases = cases)
        val passed = rows.count { row -> row.isPassed }
        System.out.println(
            """{"completed":true,"allPassed":${passed == INTEGRATION_CASE_COUNT},"matrix":"$INTEGRATION_MATRIX","matrixSha256":"$INTEGRATION_MATRIX_SHA256","count":4,"passed":$passed,"full144":"NEX","sixAdapters":"NEX","ART":"NEX","trust":"NOT_ASSESSED","cases":[${rows.joinToString(",") { row -> row.json }}]}""",
        )
        check(passed == INTEGRATION_CASE_COUNT) {
            "Four-case real-JCA integration expectations failed."
        }
    }
}
