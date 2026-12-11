package kotlinxmlsigner.evidence.certificate

import java.security.cert.X509Certificate

internal enum class OcspDelegatedResponseRejection {
    NO_MATCHING_RESPONDER,
    AMBIGUOUS_RESPONDER,
    SIGNATURE_MISMATCH,
}

internal sealed interface OcspResponderStatusResult {
    data class Direct(val result: OcspIssuerStatusResult) : OcspResponderStatusResult

    data class Delegated(val data: OcspStatusData) : OcspResponderStatusResult

    data class SignatureRejected(val reason: OcspDelegatedResponseRejection) :
        OcspResponderStatusResult

    data class AuthorizationRejected(val reason: OcspDelegationCertificateResult) :
        OcspResponderStatusResult

    data class TimeRejected(val reason: OcspTemporalRejection) : OcspResponderStatusResult
}

/**
 * Assesses response status under the selected issuer and the supported direct delegation profile.
 */
internal object OcspResponderStatusAssessment {
    fun assess(
        response: BasicOcspResponse,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        policy: OcspTimingPolicy,
        checkpoint: () -> Unit,
    ): OcspResponderStatusResult {
        val direct =
            OcspIssuerStatusAssessment.assess(
                response = response,
                targetDer = targetDer,
                issuerDer = issuerDer,
                policy = policy,
                checkpoint = checkpoint,
            )
        val reason = (direct as? OcspIssuerStatusResult.AuthenticationRejected)?.reason
        val isPossibleDelegation =
            reason == OcspIssuerAuthenticationResult.RESPONDER_ID_MISMATCH ||
                reason == OcspIssuerAuthenticationResult.SIGNATURE_MISMATCH
        val directResult = OcspResponderStatusResult.Direct(direct)
        if (!isPossibleDelegation) return directResult
        val delegated =
            assessDelegate(
                response = response,
                issuerDer = issuerDer,
                policy = policy,
                checkpoint = checkpoint,
            )
        return if (
            reason == OcspIssuerAuthenticationResult.SIGNATURE_MISMATCH &&
                delegated ==
                    OcspResponderStatusResult.SignatureRejected(
                        OcspDelegatedResponseRejection.NO_MATCHING_RESPONDER,
                    )
        ) {
            directResult
        } else {
            delegated
        }
    }

    private fun assessDelegate(
        response: BasicOcspResponse,
        issuerDer: ByteArray,
        policy: OcspTimingPolicy,
        checkpoint: () -> Unit,
    ): OcspResponderStatusResult {
        val dataDer = response.copyResponseDataDer()
        val matches = selectCandidates(response, dataDer, checkpoint)
        val candidate = matches.singleOrNull()
        return when {
            matches.isEmpty() ->
                OcspResponderStatusResult.SignatureRejected(
                    OcspDelegatedResponseRejection.NO_MATCHING_RESPONDER,
                )
            candidate == null ->
                OcspResponderStatusResult.SignatureRejected(
                    OcspDelegatedResponseRejection.AMBIGUOUS_RESPONDER,
                )
            !OcspIssuerAuthentication.signatureMatches(
                response = response,
                dataDer = dataDer,
                signer = candidate.certificate,
                checkpoint = checkpoint,
            ) ->
                OcspResponderStatusResult.SignatureRejected(
                    OcspDelegatedResponseRejection.SIGNATURE_MISMATCH,
                )
            else ->
                assessAuthorized(
                    data = OcspStatusDataReader.read(response, checkpoint),
                    candidate = candidate,
                    issuerDer = issuerDer,
                    policy = policy,
                    checkpoint = checkpoint,
                )
        }
    }

    private fun selectCandidates(
        response: BasicOcspResponse,
        dataDer: ByteArray,
        checkpoint: () -> Unit,
    ): List<OcspDelegateCandidate> =
        response.copyCertificates().mapNotNull { der ->
            checkpoint()
            val certificate =
                OcspIssuerAuthentication.certificate(der, isIssuer = false, checkpoint = checkpoint)
            val isMatching =
                OcspIssuerAuthentication.responderMatches(
                    dataDer = dataDer,
                    signer = certificate,
                    signerDer = der,
                    checkpoint = checkpoint,
                )
            if (isMatching) OcspDelegateCandidate(der = der, certificate = certificate) else null
        }

    private fun assessAuthorized(
        data: OcspStatusData,
        candidate: OcspDelegateCandidate,
        issuerDer: ByteArray,
        policy: OcspTimingPolicy,
        checkpoint: () -> Unit,
    ): OcspResponderStatusResult {
        val delegation =
            OcspDelegationCertificatePolicy.assess(
                issuerDer = issuerDer,
                responderDer = candidate.der,
                times =
                    OcspDelegationTimes(
                        producedAt = data.producedAt,
                        evaluationTime = policy.evaluationTime,
                    ),
                checkpoint = checkpoint,
            )
        if (delegation != OcspDelegationCertificateResult.NO_CHECK_DELEGATION_VALID) {
            return OcspResponderStatusResult.AuthorizationRejected(delegation)
        }
        val validity =
            NativePathCertificateReader.read(issuerDer, isAnchor = true, checkpoint = checkpoint)
                .validity
        val temporal = OcspIssuerStatusAssessment.evaluate(data, validity, policy)
        checkpoint()
        return if (temporal == null) {
            OcspResponderStatusResult.Delegated(data)
        } else {
            OcspResponderStatusResult.TimeRejected(temporal)
        }
    }

    private data class OcspDelegateCandidate(val der: ByteArray, val certificate: X509Certificate)
}
