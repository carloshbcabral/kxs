package kotlinxmlsigner.verification.certificate

import java.security.cert.CRLReason
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflineCrlAssessor
import kotlinxmlsigner.evidence.certificate.OfflineCrlChronology
import kotlinxmlsigner.evidence.certificate.OfflineCrlRejection
import kotlinxmlsigner.evidence.certificate.OfflineCrlResult
import kotlinxmlsigner.evidence.certificate.OfflineCrlUnavailableReason

internal class OfflineCrlIssuerCases(private val load: (String) -> ByteArray) {
    private val assessor = OfflineCrlAssessor()
    private val rsaIssuer = load("CRL_RSA_ISSUER.der")
    private val rsaTarget = load("CRL_RSA_TARGET.der")
    private val hold = load("CRL_CERTIFICATE_HOLD.der")
    private val issued = Instant.parse("2033-01-01T12:00:00Z")
    private val at = Instant.parse("2033-01-02T13:00:00Z")
    private val expires = Instant.parse("2033-01-04T00:00:00Z")

    suspend fun observe(): List<String> =
        observeLifecycle() + observeScopeAlternatives() + observeAlgorithmAlternatives()

    private suspend fun observeLifecycle(): List<String> {
        val held = assessRsa(hold)
        check(
            held is OfflineCrlResult.Revoked && held.revocationReason == CRLReason.CERTIFICATE_HOLD,
        )
        check(held.revocationTime == issued && held.evaluationTime == at)
        check(held.thisUpdate == issued && held.nextUpdate == expires)
        val renewedIssuer = load("CRL_RSA_RENEWED_ISSUER.der")
        val unavailable = assessRsa(list = hold, issuer = renewedIssuer)
        check(unavailable is OfflineCrlResult.Unavailable)
        check(unavailable.reason == OfflineCrlUnavailableReason.SIGNER_OUTSIDE_VALIDITY)
        check(unavailable.thisUpdate == issued && unavailable.nextUpdate == expires)
        check(unavailable.evaluationTime == at)
        val chronology =
            assessor.inspectChronology(
                crlDer = hold,
                targetCertificateDer = rsaTarget,
                issuerCertificateDer = renewedIssuer,
            )
        check(chronology is OfflineCrlChronology.Observed && !chronology.issuedWithinIssuerValidity)
        check(chronology.thisUpdate == issued && chronology.nextUpdate == expires)
        check(chronology.targetEntryDate == issued && !chronology.hasEntriesAfterThisUpdate)
        return listOf(
            "CERTIFICATE_HOLD_RETAINS_SIGNED_REASON_AND_EQUAL_ISSUE_TIME",
            "RENEWED_ISSUER_DOES_NOT_COVER_ORIGINAL_ISSUE_TIME",
            "RENEWED_ISSUER_CHRONOLOGY_RETAINS_SIGNED_ENTRY_AND_OUTSIDE_ISSUE",
        )
    }

    private suspend fun observeScopeAlternatives(): List<String> =
        listOf(
                "CRL_DELTA.der" to "DELTA_LIST_REQUIRES_A_SEPARATE_PROFILE",
                "CRL_FRESHEST.der" to "FRESHEST_CRL_REQUIRES_A_SEPARATE_PROFILE",
                "CRL_ONLY_USER_CERTIFICATES.der" to "SCOPED_USER_LIST_REQUIRES_A_SEPARATE_PROFILE",
            )
            .map { (fixture, observation) ->
                val value = assessRsa(load(fixture))
                check(
                    value is OfflineCrlResult.Rejected &&
                        value.reason == OfflineCrlRejection.UNSUPPORTED_PROFILE,
                )
                observation
            }

    private suspend fun observeAlgorithmAlternatives(): List<String> {
        val rsa = assessRsa(load("CRL_RSA_SHA384.der"))
        check(
            rsa is OfflineCrlResult.Rejected &&
                rsa.reason == OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        )
        val ec =
            assessor.assess(
                crlDer = load("CRL_ECDSA_SHA256.der"),
                targetCertificateDer = load("CRL_EC_TARGET.der"),
                issuerCertificateDer = load("CRL_EC_ISSUER.der"),
                evaluationTime = at,
            )
        check(
            ec is OfflineCrlResult.Rejected &&
                ec.reason == OfflineCrlRejection.UNSUPPORTED_ALGORITHM,
        )
        return listOf(
            "RSA_SHA384_LIST_IS_OUTSIDE_THE_DIRECT_SIGNATURE_PROFILE",
            "ECDSA_SHA256_LIST_IS_OUTSIDE_THE_DIRECT_SIGNATURE_PROFILE",
        )
    }

    private suspend fun assessRsa(
        list: ByteArray,
        issuer: ByteArray = rsaIssuer,
    ): OfflineCrlResult =
        assessor.assess(
            crlDer = list,
            targetCertificateDer = rsaTarget,
            issuerCertificateDer = issuer,
            evaluationTime = at,
        )
}
