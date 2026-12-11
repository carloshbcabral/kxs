package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.certificate.OfflineOcspPolicy
import kotlinxmlsigner.evidence.certificate.OfflineOcspRejection
import kotlinxmlsigner.evidence.certificate.OfflineOcspResponseAssessor
import kotlinxmlsigner.evidence.certificate.OfflineOcspResult
import kotlinxmlsigner.evidence.certificate.OfflineOcspStatus
import kotlinxmlsigner.evidence.certificate.OfflineOcspUnavailableReason

private const val MATRIX = "ocsp-response-offline"
private const val EXPECTED_ROWS = 38
private const val FIRST_TIMING_SEQUENCE = 28
private const val RESERVED_TIMING_IDS = 2
private const val CASE_ID_WIDTH = 3
private const val FIRST_OMITTED_HISTORICAL_ID = 16
private const val CESSATION_OF_OPERATION = 5
private const val MANIFEST_COLUMNS = 3
private const val MANIFEST_LIMIT = 2048
private const val FIXTURE_LIMIT = 16_384
private const val ISSUER_CERTIFICATE = "ISSUER.der"
private const val TARGET_CERTIFICATE = "TARGET.der"
private const val ISSUER_NOT_AFTER = "2027-02-19T08:47:37Z"
private const val DIRECT_RESPONSE = "DIRECT.der"
private const val DELEGATED_RESPONSE = "DELEGATED.der"
private const val DIRECT_RESPONSE_TIME = "2026-11-21T08:47:38Z"
private const val REVOCATION_FIXTURE_TIME = "2026-11-21T09:13:08Z"
private const val WITHOUT_NEXT_UPDATE = "WITHOUT_NEXT_UPDATE.der"
private const val WITHOUT_REVOCATION_REASON = "WITHOUT_REVOCATION_REASON.der"
private const val RESPONDER_POLICY_EVALUATION_TIME = "2026-11-21T09:30:42Z"

internal object RunOfflineOcspResponseContracts {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2) { "Supply the public corpus directory and manifest digest." }
        val root = Path.of(arguments[0]).toAbsolutePath().normalize()
        val fixtures = readOcspFixtures(root, expectedManifest = arguments[1])
        val publicCases = PublicOcspCases(fixtures::getValue)
        val rows =
            publicCases.observe() +
                OfflineOcspPublicSafetyCases(fixtures::getValue).observe() +
                publicCases.observeProcessingFailures() +
                publicCases.observeOptionalFields() +
                publicCases.observeTimingBoundaries() +
                observeIssuerSelection(fixtures::getValue)
        check(rows.size == EXPECTED_ROWS)
        val json =
            rows
                .mapIndexed { index, row ->
                    val sequence = index + 1
                    val historicalId =
                        when {
                            sequence < FIRST_OMITTED_HISTORICAL_ID -> sequence
                            sequence < FIRST_TIMING_SEQUENCE -> sequence + 1
                            else -> sequence + 1 + RESERVED_TIMING_IDS
                        }
                    val id = "C" + historicalId.toString().padStart(CASE_ID_WIDTH, '0')
                    val observation =
                        row.replace(oldChar = '-', newChar = '_')
                            .replace(oldChar = '|', newChar = '_')
                            .uppercase()
                    check(observation.matches(Regex("[A-Z][A-Z0-9_]+")))
                    """{"id":"$id","status":"PASS","observation":"$observation"}"""
                }
                .joinToString(",")
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"$MATRIX","cases":[$json]}""",
        )
    }
}

private suspend fun observeIssuerSelection(load: (String) -> ByteArray): List<String> {
    val issuer = load(ISSUER_CERTIFICATE)
    val target = load(TARGET_CERTIFICATE)
    val assessor = OfflineOcspResponseAssessor()
    val atProduction = OfflineOcspPolicy(Instant.parse(DIRECT_RESPONSE_TIME), 1.days)
    val direct = load(DIRECT_RESPONSE)
    val wrongIssuer =
        assessor.assess(
            responseDer = direct,
            targetCertificateDer = target,
            issuerCertificateDer = target,
            policy = atProduction,
        )
    checkRejected(wrongIssuer, OfflineOcspRejection.CERTIFICATE_ID_MISMATCH)
    val differentIssuerName =
        assessor.assess(
            responseDer = direct,
            targetCertificateDer = load("FOREIGN_TARGET.der"),
            issuerCertificateDer = issuer,
            policy = atProduction,
        )
    checkRejected(differentIssuerName, OfflineOcspRejection.CERTIFICATE_ID_MISMATCH)

    val issuerNotAfter = Instant.parse(ISSUER_NOT_AFTER)
    val expiredIssuer =
        assessor.assess(
            responseDer = load(DELEGATED_RESPONSE),
            targetCertificateDer = target,
            issuerCertificateDer = issuer,
            policy = OfflineOcspPolicy(issuerNotAfter + 1.nanoseconds, 180.days),
        )
    checkRejected(expiredIssuer, OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY)
    return listOf(
        "WRONG_ISSUER_KEY_CERTIFICATE_ID_MISMATCH",
        "TARGET_WITH_DIFFERENT_ISSUER_NAME_CERTIFICATE_ID_MISMATCH",
        "DELEGATION_AFTER_ISSUER_EXPIRY_REJECTED",
    )
}

private fun checkRejected(result: OfflineOcspResult, reason: OfflineOcspRejection) {
    check(result is OfflineOcspResult.Rejected && result.reason == reason)
}

private class PublicOcspCases(private val load: (String) -> ByteArray) {
    private val issuer = load(ISSUER_CERTIFICATE)
    private val target = load(TARGET_CERTIFICATE)
    private val assessor = OfflineOcspResponseAssessor()

    suspend fun observe(): List<String> = observeStatuses() + observeResponderPolicy()

    suspend fun observeTimingBoundaries(): List<String> {
        val producedAt = Instant.parse(DIRECT_RESPONSE_TIME)
        check(
            runCatching { OfflineOcspPolicy(producedAt, -1.nanoseconds) }.exceptionOrNull()
                is IllegalArgumentException,
        )
        check(
            runCatching { OfflineOcspPolicy(producedAt, Duration.INFINITE) }.exceptionOrNull()
                is IllegalArgumentException,
        )
        checkTimingGood(evidenceAt(DIRECT_RESPONSE, producedAt, Duration.ZERO))

        val nextUpdate = Instant.parse("2026-11-28T08:47:38Z")
        val wideAge = 180.days
        checkTimingGood(evidenceAt(DIRECT_RESPONSE, nextUpdate - 1.nanoseconds, wideAge))

        val delegatedTime = Instant.parse("2026-11-21T09:18:14Z")
        val delegated = evidenceAt(DELEGATED_RESPONSE, delegatedTime + 1.nanoseconds, Duration.ZERO)
        check(
            delegated is OfflineOcspResult.Rejected &&
                delegated.reason == OfflineOcspRejection.STALE_EVIDENCE,
        )

        val issuerNotAfter = Instant.parse(ISSUER_NOT_AFTER)
        checkTimingGood(evidenceAt(WITHOUT_NEXT_UPDATE, issuerNotAfter, wideAge))
        val expired = evidenceAt(WITHOUT_NEXT_UPDATE, issuerNotAfter + 1.nanoseconds, wideAge)
        check(
            expired is OfflineOcspResult.Rejected &&
                expired.reason == OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY,
        )
        val delegateNotAfter = Instant.parse("2026-12-21T09:18:14Z")
        val atExpiry = evidenceAt(DELEGATED_RESPONSE, delegateNotAfter, wideAge)
        check(
            atExpiry is OfflineOcspResult.Rejected &&
                atExpiry.reason == OfflineOcspRejection.STALE_EVIDENCE,
        )
        val pastExpiry = evidenceAt(DELEGATED_RESPONSE, delegateNotAfter + 1.nanoseconds, wideAge)
        check(
            pastExpiry is OfflineOcspResult.Rejected &&
                pastExpiry.reason == OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY,
        )
        return listOf(
            "NEGATIVE_MAX_AGE_REJECTED",
            "INFINITE_MAX_AGE_REJECTED",
            "ZERO_AGE_AT_PRODUCTION_GOOD",
            "DIRECT_BEFORE_NEXT_UPDATE_GOOD",
            "DELEGATED_PAST_ZERO_AGE_STALE",
            "DIRECT_AT_ISSUER_NOT_AFTER_GOOD",
            "DIRECT_AFTER_ISSUER_NOT_AFTER_REJECTED",
            "DELEGATED_AT_CERTIFICATE_EXPIRY_STALE_THEN_OUTSIDE_VALIDITY",
        )
    }

    private fun checkTimingGood(result: OfflineOcspResult) {
        check(result is OfflineOcspResult.Applicable && result.status == OfflineOcspStatus.GOOD)
    }

    suspend fun observeProcessingFailures(): List<String> =
        listOf(
                OfflineOcspUnavailableReason.MALFORMED_REQUEST,
                OfflineOcspUnavailableReason.INTERNAL_ERROR,
                OfflineOcspUnavailableReason.SIGNATURE_REQUIRED,
                OfflineOcspUnavailableReason.UNAUTHORIZED,
            )
            .map { expected ->
                val result =
                    evidence(
                        path = "${expected.name}.der",
                        at = RESPONDER_POLICY_EVALUATION_TIME,
                        maximumAge = 1.days,
                    )
                check(result is OfflineOcspResult.Unavailable && result.reason == expected)
                "processing-status|${result.reason.name}"
            }

    suspend fun observeOptionalFields(): List<String> =
        observeMissingNextUpdate() + observeMissingRevocationReason()

    private suspend fun observeMissingNextUpdate(): List<String> {
        val signedTime = Instant.parse("2026-11-21T11:11:22Z")
        val maximumAge = 1.hours
        val boundary = signedTime + maximumAge
        val applicable =
            evidenceAt(path = WITHOUT_NEXT_UPDATE, at = boundary, maximumAge = maximumAge)
        check(applicable is OfflineOcspResult.Applicable)
        check(applicable.status == OfflineOcspStatus.GOOD && applicable.evaluationTime == boundary)
        check(applicable.producedAt == signedTime && applicable.thisUpdate == signedTime)
        check(applicable.nextUpdate == null)
        check(applicable.revocationTime == null && applicable.revocationReasonCode == null)

        val tooOld =
            evidenceAt(
                path = WITHOUT_NEXT_UPDATE,
                at = boundary + 1.nanoseconds,
                maximumAge = maximumAge,
            )
        check(
            tooOld is OfflineOcspResult.Rejected &&
                tooOld.reason == OfflineOcspRejection.STALE_EVIDENCE,
        )
        return listOf(
            "good-without-next-update|GOOD_AT_MAXIMUM_AGE",
            "good-without-next-update-plus-1ns|STALE_EVIDENCE",
        )
    }

    private suspend fun observeMissingRevocationReason(): List<String> {
        val signedTime = Instant.parse("2026-11-21T11:11:23Z")
        val signedNextUpdate = Instant.parse("2026-11-28T11:11:23Z")
        val signedRevocationTime = Instant.parse(REVOCATION_FIXTURE_TIME)
        val revoked =
            evidenceAt(path = WITHOUT_REVOCATION_REASON, at = signedTime, maximumAge = 1.hours)
        check(revoked is OfflineOcspResult.Applicable)
        check(revoked.status == OfflineOcspStatus.REVOKED && revoked.evaluationTime == signedTime)
        check(revoked.producedAt == signedTime && revoked.thisUpdate == signedTime)
        check(revoked.nextUpdate == signedNextUpdate)
        check(
            revoked.revocationTime == signedRevocationTime && revoked.revocationReasonCode == null,
        )
        return listOf("revoked-without-reason|REVOKED_WITH_EXACT_SIGNED_TIME")
    }

    private suspend fun evidence(
        path: String,
        at: String,
        maximumAge: Duration = 30.days,
    ): OfflineOcspResult = evidenceAt(path = path, at = Instant.parse(at), maximumAge = maximumAge)

    private suspend fun evidenceAt(
        path: String,
        at: Instant,
        maximumAge: Duration,
    ): OfflineOcspResult =
        assessor.assess(
            responseDer = load(path),
            targetCertificateDer = target,
            issuerCertificateDer = issuer,
            policy = OfflineOcspPolicy(evaluationTime = at, maximumAge = maximumAge),
        )

    private suspend fun observeStatuses(): List<String> {
        val direct = evidence(path = DIRECT_RESPONSE, at = DIRECT_RESPONSE_TIME)
        check(direct is OfflineOcspResult.Applicable && direct.status == OfflineOcspStatus.GOOD)
        val keyed = evidence(path = "BY_KEY.der", at = "2026-11-21T09:03:06Z")
        check(keyed is OfflineOcspResult.Applicable && keyed.status == OfflineOcspStatus.GOOD)
        val delegated = evidence(path = DELEGATED_RESPONSE, at = "2026-11-21T09:18:14Z")
        check(
            delegated is OfflineOcspResult.Applicable && delegated.status == OfflineOcspStatus.GOOD,
        )
        val revoked = evidence(path = "REVOKED.der", at = REVOCATION_FIXTURE_TIME)
        check(
            revoked is OfflineOcspResult.Applicable && revoked.status == OfflineOcspStatus.REVOKED,
        )
        check(
            revoked.revocationReasonCode == CESSATION_OF_OPERATION &&
                revoked.revocationTime == revoked.evaluationTime,
        )
        val unknown = evidence(path = "UNKNOWN.der", at = REVOCATION_FIXTURE_TIME)
        check(
            unknown is OfflineOcspResult.Applicable && unknown.status == OfflineOcspStatus.UNKNOWN,
        )
        return listOf(
            "direct|GOOD",
            "keyed|GOOD",
            "delegated|GOOD",
            "revoked|REVOKED",
            "unknown|UNKNOWN",
        )
    }

    private suspend fun observeResponderPolicy(): List<String> {
        val noCheck = evidence(path = "WITHOUT_NOCHECK.der", at = RESPONDER_POLICY_EVALUATION_TIME)
        check(
            noCheck is OfflineOcspResult.Unavailable &&
                noCheck.reason == OfflineOcspUnavailableReason.RESPONDER_REVOCATION_REQUIRED,
        )
        val noPurpose =
            evidence(path = "WITHOUT_OCSP_EKU.der", at = RESPONDER_POLICY_EVALUATION_TIME)
        check(
            noPurpose is OfflineOcspResult.Rejected &&
                noPurpose.reason == OfflineOcspRejection.RESPONDER_UNAUTHORIZED,
        )
        val stale = evidence(path = DIRECT_RESPONSE, at = "2026-11-28T08:47:38Z")
        check(
            stale is OfflineOcspResult.Rejected &&
                stale.reason == OfflineOcspRejection.STALE_EVIDENCE,
        )
        val unavailable =
            evidence(
                path = "TRY_LATER.der",
                at = RESPONDER_POLICY_EVALUATION_TIME,
                maximumAge = 1.days,
            )
        check(
            unavailable is OfflineOcspResult.Unavailable &&
                unavailable.reason == OfflineOcspUnavailableReason.TRY_LATER,
        )
        return listOf(
            "no-responder-evidence|UNAVAILABLE",
            "no-responder-purpose|REJECTED",
            "stale|REJECTED",
            "processing-status|UNAVAILABLE",
        )
    }
}

private fun readOcspFixtures(root: Path, expectedManifest: String): Map<String, ByteArray> {
    val manifest = readBoundedFile(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hashFixture(manifest) == expectedManifest) { "OCSP corpus manifest differs." }
    val lines =
        manifest.decodeToString(throwOnInvalidSequence = true).lines().filter { it.isNotEmpty() }
    check(lines.firstOrNull() == "id\tbytes\tsha256") { "OCSP manifest schema differs." }
    val expectedNames =
        listOf(
            ISSUER_CERTIFICATE,
            TARGET_CERTIFICATE,
            DIRECT_RESPONSE,
            "BY_KEY.der",
            DELEGATED_RESPONSE,
            "REVOKED.der",
            "UNKNOWN.der",
            "WITHOUT_NOCHECK.der",
            "WITHOUT_OCSP_EKU.der",
            "TRY_LATER.der",
            "MALFORMED_REQUEST.der",
            "INTERNAL_ERROR.der",
            "SIGNATURE_REQUIRED.der",
            "UNAUTHORIZED.der",
            WITHOUT_NEXT_UPDATE,
            WITHOUT_REVOCATION_REASON,
            "FOREIGN_TARGET.der",
        )
    val rows =
        lines
            .asSequence()
            .drop(1)
            .map { it.split('\t') }
            .filter { it.first() in expectedNames }
            .toList()
    check(rows.all { it.size == MANIFEST_COLUMNS } && rows.map { it.first() } == expectedNames) {
        "OCSP fixture membership or order differs."
    }
    return rows.associate { (name, length, sha256) ->
        val bytes = readBoundedFile(root.resolve(name), FIXTURE_LIMIT)
        check(bytes.size == length.toInt() && hashFixture(bytes) == sha256) {
            "OCSP fixture differs."
        }
        name to bytes
    }
}

private fun readBoundedFile(path: Path, limit: Int): ByteArray {
    check(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
    val size = Files.size(path)
    check(size in 1..limit.toLong()) { "OCSP fixture size exceeds its bounds." }
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) { "OCSP fixture changed during its bounded read." }
    }
    return bytes
}

private fun hashFixture(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
