package kotlinxmlsigner.evidence.certificate

import kotlin.time.Instant

internal fun OcspResponderStatusResult.toOfflineResult(evaluationTime: Instant): OfflineOcspResult =
    when (this) {
        is OcspResponderStatusResult.Direct -> result.toOfflineResult(evaluationTime)
        is OcspResponderStatusResult.Delegated -> data.applicable(evaluationTime)
        is OcspResponderStatusResult.TimeRejected -> reason.rejected()
        is OcspResponderStatusResult.SignatureRejected ->
            OfflineOcspResult.Rejected(
                when (reason) {
                    OcspDelegatedResponseRejection.NO_MATCHING_RESPONDER ->
                        OfflineOcspRejection.RESPONDER_MISMATCH
                    OcspDelegatedResponseRejection.AMBIGUOUS_RESPONDER ->
                        OfflineOcspRejection.AMBIGUOUS_RESPONDER
                    OcspDelegatedResponseRejection.SIGNATURE_MISMATCH ->
                        OfflineOcspRejection.INVALID_SIGNATURE
                },
            )
        is OcspResponderStatusResult.AuthorizationRejected -> reason.toOfflineResult()
    }

private fun OcspIssuerStatusResult.toOfflineResult(evaluationTime: Instant): OfflineOcspResult =
    when (this) {
        is OcspIssuerStatusResult.Applicable -> data.applicable(evaluationTime)
        is OcspIssuerStatusResult.TimeRejected -> reason.rejected()
        is OcspIssuerStatusResult.AuthenticationRejected ->
            OfflineOcspResult.Rejected(
                when (reason) {
                    OcspIssuerAuthenticationResult.CERTIFICATE_ID_MISMATCH ->
                        OfflineOcspRejection.CERTIFICATE_ID_MISMATCH
                    OcspIssuerAuthenticationResult.ISSUER_MISMATCH ->
                        OfflineOcspRejection.ISSUER_MISMATCH
                    OcspIssuerAuthenticationResult.RESPONDER_ID_MISMATCH ->
                        OfflineOcspRejection.RESPONDER_MISMATCH
                    OcspIssuerAuthenticationResult.SIGNATURE_MISMATCH ->
                        OfflineOcspRejection.INVALID_SIGNATURE
                    OcspIssuerAuthenticationResult.ISSUER_SIGNATURE_MATCHED ->
                        error(
                            "An authenticated issuer result cannot be an authentication rejection.",
                        )
                },
            )
    }

private fun OcspDelegationCertificateResult.toOfflineResult(): OfflineOcspResult =
    when (this) {
        OcspDelegationCertificateResult.RESPONDER_REVOCATION_REQUIRED ->
            OfflineOcspResult.Unavailable(
                OfflineOcspUnavailableReason.RESPONDER_REVOCATION_REQUIRED,
            )
        OcspDelegationCertificateResult.OUTSIDE_VALIDITY ->
            OfflineOcspResult.Rejected(OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY)
        OcspDelegationCertificateResult.WRONG_ISSUER,
        OcspDelegationCertificateResult.INVALID_RESPONDER_PURPOSE ->
            OfflineOcspResult.Rejected(OfflineOcspRejection.RESPONDER_UNAUTHORIZED)
        OcspDelegationCertificateResult.NO_CHECK_DELEGATION_VALID ->
            error("A valid delegation cannot be an authorization rejection.")
    }

private fun OcspTemporalRejection.rejected(): OfflineOcspResult =
    OfflineOcspResult.Rejected(
        when (this) {
            OcspTemporalRejection.FUTURE_EVIDENCE -> OfflineOcspRejection.FUTURE_EVIDENCE
            OcspTemporalRejection.INCONSISTENT_TIMELINE ->
                OfflineOcspRejection.INCONSISTENT_TIMELINE
            OcspTemporalRejection.STALE_EVIDENCE -> OfflineOcspRejection.STALE_EVIDENCE
            OcspTemporalRejection.ISSUER_OUTSIDE_VALIDITY ->
                OfflineOcspRejection.SIGNER_OUTSIDE_VALIDITY
        },
    )

private fun OcspStatusData.applicable(evaluationTime: Instant): OfflineOcspResult =
    OfflineOcspResult.Applicable(
        status =
            when (status) {
                OcspCertificateStatus.GOOD -> OfflineOcspStatus.GOOD
                OcspCertificateStatus.REVOKED -> OfflineOcspStatus.REVOKED
                OcspCertificateStatus.UNKNOWN -> OfflineOcspStatus.UNKNOWN
            },
        evaluationTime = evaluationTime,
        data = this,
    )
