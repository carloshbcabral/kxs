package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element

internal object ResponseProcessor {
    fun authenticate(
        snapshot: ResponseSnapshot,
        operation: ResponseOperation,
    ): TimestampResponseResult {
        val fields =
            ResponseDer.sequence(
                ResponseDer.parse(
                    bytes = snapshot.response,
                    limits = operation.limits,
                    checkpoint = operation.checkpoint,
                    budget = operation.budget,
                ),
            )
        if (fields.isEmpty() || fields.size > 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val status = ResponseStatusSchema.read(fields.first(), operation.checkpoint)
        val isGranted =
            status.status == TimestampResponseStatus.GRANTED ||
                status.status == TimestampResponseStatus.GRANTED_WITH_MODIFICATIONS
        if (isGranted != (fields.size == 2)) {
            rejectResponse(TimestampResponseRejection.STATUS_TOKEN_MISMATCH)
        }
        if (!isGranted) {
            return remote(status, snapshot.response)
        }
        if (status.failures.isNotEmpty()) {
            rejectResponse(TimestampResponseRejection.STATUS_TOKEN_MISMATCH)
        }
        operation.checkpoint()
        val token = fields.last()
        val tokenBytes =
            ResponseDer.encoded(
                token,
                operation.limits.maxTokenBytes,
                TimestampResponseRejection.TOKEN_LIMIT,
            )
        val (info, envelope, signer) = authenticateCms(token, operation)
        ResponseBinding.check(
            info = info,
            envelope = envelope,
            signer = signer,
            operation = operation,
        )
        operation.checkpoint()
        // No native node, parser, certificate object or operation callback survives into the
        // result.
        val detached = info.copy(optional = info.optional.copy(tsa = null))
        val evidence =
            ResponseEvidence(
                response = snapshot.response,
                token = tokenBytes,
                tstInfo = envelope.content,
                certificate = signer.der,
            )
        return AuthenticatedTimestampResponse(
            AuthenticatedPayload(status.status, detached, evidence),
        )
    }

    fun authenticateCms(
        token: Asn1Element,
        operation: ResponseOperation,
    ): AuthenticatedCmsMaterial {
        val envelope = CmsEnvelopeSchema.read(token, operation)
        val info = TstInfoSchema.read(envelope.content, operation)
        val attributes = CmsAttributesSchema.read(envelope.signer, envelope.content, operation)
        val signer = SignerCertificates.select(envelope, attributes.ess, operation)
        TsaCertificatePolicy.check(signer, info.optional.tsa)
        ResponseSignature.verify(
            signer = envelope.signer,
            attributes = attributes,
            candidate = signer,
            operation = operation,
        )
        return AuthenticatedCmsMaterial(info, envelope, signer)
    }

    private fun remote(status: ParsedStatus, response: ByteArray): TimestampRemoteResponse =
        TimestampRemoteResponse(
            RemotePayload(
                status = status.status,
                messages = status.messages,
                failures = status.failures,
                response = response,
            ),
        )
}

internal data class AuthenticatedCmsMaterial(
    val info: ParsedTstInfo,
    val envelope: CmsEnvelope,
    val signer: CertificateCandidate,
)
