package kotlinxmlsigner.privatefixtures

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.xml.XmlIdRegistration

/** Internal host diagnostic only. The full144-row/six-adapter matrix remains NEX. */
internal object RsaInternalSmoke {
    private const val SMOKE_CASE_COUNT: Int = 28
    private const val MAXIMUM_INPUT_BYTES: Long = 8_388_608
    private const val SMOKE_TRANSPORT_FIELDS: Int = 6
    private const val SMOKE_EXPECTED_FIELD: Int = 5
    private const val SMOKE_SIGNEDINFO_FIELD: Int = 3

    @JvmStatic
    fun main(arguments: Array<String>) = runBlocking {
        require(arguments.size == 1) { "Expected copied input root." }
        val inputs = Path.of(arguments.single()).toAbsolutePath().normalize()
        val lines = Files.readAllLines(inputs.resolve("smoke-cases.tsv"), StandardCharsets.UTF_8)
        require(lines.first() == "rsa-internal-smoke-v1" && lines.size == SMOKE_CASE_COUNT + 1) {
            "Frozen smoke input count/schema differs."
        }
        val rows = lines.drop(1).map { line -> parseRow(inputs = inputs, line = line) }
        require(rows.map { row -> row.id }.distinct().size == SMOKE_CASE_COUNT) {
            "Duplicate smoke case."
        }
        val observations = observeSmokeRows(rows)
        val passedCount = observations.count { observation -> observation.isPassed }
        val rowJson = observations.joinToString(",") { observation -> observation.json }
        System.out.println(
            """{"schema":"rsa-internal-smoke-v1","completed":true,"total":28,"passed":$passedCount,"allPassed":${passedCount == SMOKE_CASE_COUNT},"scope":"INTERNAL_ENGINE_SMOKE_ONLY","fullMatrix144":"NEX","sixAdapters":"NEX","android":"NEX","coverageLocationFacade":"NEX","trust":"NOT_ASSESSED","releaseQualified":false,"cases":[$rowJson]}""",
        )
        check(passedCount == SMOKE_CASE_COUNT) { "Internal smoke expectations failed." }
    }

    private suspend fun observeSmokeRows(
        rows: List<SmokeCase>,
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<SmokeObservation> = withContext(workerDispatcher) { rows.map { row -> execute(row) } }

    private fun requireSmoke(condition: Boolean, code: String) {
        if (!condition) {
            throw SmokeAssertion(code)
        }
    }

    private fun parseRow(inputs: Path, line: String): SmokeCase {
        val fields = line.split('\t')
        require(fields.size == SMOKE_TRANSPORT_FIELDS) { "Expected six transport fields." }
        val decoded = fields.map { field ->
            val bytes = Base64.getDecoder().decode(field)
            require(Base64.getEncoder().encodeToString(bytes) == field) {
                "Noncanonical transport Base64."
            }
            String(bytes, StandardCharsets.UTF_8)
        }
        val id = decoded[0]
        require(id.matches(Regex("[A-Z0-9_-]{1,80}"))) { "Invalid smoke identity." }
        val publicKey =
            KeyFactory.getInstance("RSA")
                .generatePublic(
                    X509EncodedKeySpec(readInput(inputs = inputs, relative = decoded[2])),
                )
        val referenceInputs =
            if (decoded[4].isEmpty()) {
                emptyList()
            } else {
                decoded[4].split('\n').map { relative -> readInput(inputs, relative) }
            }
        return SmokeCase(
            id = id,
            xml = String(readInput(inputs, decoded[1]), StandardCharsets.UTF_8),
            key = publicKey,
            signedInfo = readInput(inputs, decoded[SMOKE_SIGNEDINFO_FIELD]),
            referenceInputs = referenceInputs,
            expected = decoded[SMOKE_EXPECTED_FIELD],
        )
    }

    private fun readInput(inputs: Path, relative: String): ByteArray {
        val path = inputs.resolve(relative).normalize()
        require(path.startsWith(inputs)) { "Input escaped copied root." }
        require(Files.size(path) <= MAXIMUM_INPUT_BYTES) { "Smoke input byte cap." }
        return Files.readAllBytes(path)
    }

    private suspend fun execute(case: SmokeCase): SmokeObservation {
        val context = currentCoroutineContext()
        val work =
            XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = { context.ensureActive() })
        val crypto =
            ReceiptCrypto(
                delegate =
                    JcaSignatureCrypto(
                        rsaPolicy = SignatureRsaPolicy(),
                        checkpoint = work.checkpoint,
                    ),
                signedInfo = case.signedInfo,
                references = case.referenceInputs,
            )
        return try {
            observePreparedSmoke(case = case, work = work, crypto = crypto)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: XmlReferenceException) {
            referenceFailureRow(case = case, crypto = crypto, failure = failure)
        } catch (failure: SignatureOperationException) {
            signatureFailureRow(case = case, crypto = crypto, failure = failure)
        } catch (failure: SmokeAssertion) {
            SmokeObservation(
                isPassed = false,
                json =
                    """{"id":"${case.id}","status":"FAIL","code":"${failure.code}","expected":"${case.expected}"}""",
            )
        } catch (_: Exception) {
            SmokeObservation(
                isPassed = false,
                json =
                    """{"id":"${case.id}","status":"FAIL","code":"UNEXPECTED_FAILURE","expected":"${case.expected}"}""",
            )
        }
    }

    private fun observePreparedSmoke(
        case: SmokeCase,
        work: XmlSelectionWork,
        crypto: ReceiptCrypto,
    ): SmokeObservation {
        val snapshot =
            XmlSnapshot.prepare(
                xml = case.xml,
                idPolicy =
                    XmlIdPolicy(
                        registrations =
                            listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                    ),
                limits = XmlLimits(),
                work = work,
            )
        val signature = snapshot.findId("sig1") ?: throw SmokeAssertion("SIGNATURE_ID_MISSING")
        requireSmoke(
            snapshot.record(signature).parent == snapshot.rootKey,
            "SIGNATURE_LOCATION_CHANGED",
        )
        val result =
            SignatureVerificationEngine(
                    tree = SignatureTree(snapshot = snapshot, work = work),
                    limits = SignatureOperationLimits(),
                    xmlOutputLimit = XmlLimits().maxOutputBytes,
                    crypto = crypto,
                )
                .verify(signature = signature, key = case.key)
        validateSmokeResult(case = case, result = result, crypto = crypto)
        return SmokeObservation(
            isPassed = true,
            json =
                """{"id":"${case.id}","status":"PASS","signature":"${result.signatureState}","integrity":"${result.integrityState}","referenceStates":[${result.references.joinToString(",") { reference -> "\"${reference.state}\"" }}],"expected":"${case.expected}","signedInfoReceiptMatched":true,"referenceReceiptsMatched":${crypto.digestCalls}}""",
        )
    }

    private fun validateSmokeResult(
        case: SmokeCase,
        result: SignatureEngineResult,
        crypto: ReceiptCrypto,
    ) {
        requireSmoke(crypto.isSignedInfoCompared, "SIGNEDINFO_NOT_COMPARED")
        requireSmoke(crypto.digestCalls == case.referenceInputs.size, "DIGEST_CALL_COUNT")
        requireSmoke(result.signatureState == SignatureCheckState.VALID, "SIGNATURE_STATE")
        when (case.expected) {
            "VALID" -> {
                requireSmoke(
                    result.integrityState == SignatureCheckState.VALID,
                    "INTEGRITY_STATE",
                )
                requireSmoke(
                    result.references.all { reference ->
                        reference.state == SignatureCheckState.VALID && reference.failure == null
                    },
                    "REFERENCE_STATE",
                )
            }
            "URI_MALFORMED" -> {
                throw SmokeAssertion("URI_PREFLIGHT_REJECTION_MISSING")
            }
            "DIGEST_MISMATCH" -> {
                requireSmoke(
                    result.integrityState == SignatureCheckState.INVALID,
                    "INTEGRITY_STATE",
                )
                val reference = result.references.single()
                requireSmoke(
                    reference.state == SignatureCheckState.INVALID && reference.failure == null,
                    "DIGEST_MISMATCH_STATE",
                )
            }
            else -> {
                throw SmokeAssertion("EXPECTED_REJECTION_MISSING")
            }
        }
    }

    private fun referenceFailureRow(
        case: SmokeCase,
        crypto: ReceiptCrypto,
        failure: XmlReferenceException,
    ): SmokeObservation {

        val isPassed =
            case.expected == "URI_MALFORMED" &&
                failure.reason == XmlReferenceRejection.MALFORMED_REFERENCE &&
                crypto.verifyCalls == 0 &&
                crypto.digestCalls == 0 &&
                !crypto.isSignedInfoCompared &&
                failure.cause == null &&
                failure.suppressed.isEmpty()
        return SmokeObservation(
            isPassed = isPassed,
            json =
                """{"id":"${case.id}","status":"${if (isPassed) "PASS" else "FAIL"}","referenceRejection":"${failure.reason}","signature":"NOT_EVALUATED","integrity":"NOT_EVALUATED","cryptoVerifyCalls":${crypto.verifyCalls},"cryptoDigestCalls":${crypto.digestCalls},"expected":"${case.expected}"}""",
        )
    }

    private fun signatureFailureRow(
        case: SmokeCase,
        crypto: ReceiptCrypto,
        failure: SignatureOperationException,
    ): SmokeObservation {

        val isPassed =
            case.expected == "KEY_SIZE" &&
                failure.reason == SignatureRejection.KEY_SIZE &&
                crypto.verifyCalls == 1 &&
                crypto.isSignedInfoCompared &&
                crypto.digestCalls == 0 &&
                failure.cause == null &&
                failure.suppressed.isEmpty()
        return SmokeObservation(
            isPassed = isPassed,
            json =
                """{"id":"${case.id}","status":"${if (isPassed) "PASS" else "FAIL"}","operationRejection":"${failure.reason}","expected":"${case.expected}"}""",
        )
    }

    private class ReceiptCrypto(
        private val delegate: SignatureCrypto,
        private val signedInfo: ByteArray,
        private val references: List<ByteArray>,
    ) : SignatureCrypto {
        var isSignedInfoCompared: Boolean = false
            private set

        var digestCalls: Int = 0
            private set

        var verifyCalls: Int = 0
            private set

        override fun verify(
            key: PublicKey,
            signedInfo: ByteArray,
            signatureValue: ByteArray,
            method: SignatureMethod,
        ): Boolean {
            check(method == SignatureMethod.RSA_SHA256)
            verifyCalls++
            requireSmoke(
                MessageDigest.isEqual(this.signedInfo, signedInfo),
                "CANONICAL_SIGNEDINFO_MISMATCH",
            )
            isSignedInfoCompared = true
            return delegate.verify(
                key = key,
                signedInfo = signedInfo,
                signatureValue = signatureValue,
                method = method,
            )
        }

        override fun digest(canonicalBytes: ByteArray): ByteArray {
            val index = digestCalls
            digestCalls++
            requireSmoke(index < references.size, "UNEXPECTED_DIGEST_CALL")
            requireSmoke(
                MessageDigest.isEqual(references[index], canonicalBytes),
                "CANONICAL_REFERENCE_MISMATCH",
            )
            return delegate.digest(canonicalBytes)
        }
    }

    private data class SmokeCase(
        val id: String,
        val xml: String,
        val key: PublicKey,
        val signedInfo: ByteArray,
        val referenceInputs: List<ByteArray>,
        val expected: String,
    )

    private data class SmokeObservation(val isPassed: Boolean, val json: String)

    private class SmokeAssertion(val code: String) : IllegalStateException(code)
}
