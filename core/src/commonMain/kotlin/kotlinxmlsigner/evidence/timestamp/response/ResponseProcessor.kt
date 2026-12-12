package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Structure
import kotlinxmlsigner.internal.crypto.OptimalSignatures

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
                    onOversized = { rejectOversizedTree(it, operation) },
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
        ResponseBinding(operation, snapshot.policies)
            .check(
                info = info,
                envelope = envelope,
                signer = signer,
                expected = snapshot.expected,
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
        val parsed = ParsedCmsToken(envelope, attributes)
        val signer = CmsCertificates.select(parsed, operation)
        TsaCertificatePolicy.check(signer, info.optional.tsa, operation.checkpoint)
        CmsSignature.verify(
            token = parsed,
            certificate = signer,
            operation = operation,
            primitives = OptimalSignatures,
        )
        return AuthenticatedCmsMaterial(info, envelope, signer)
    }

    // Never access values, sort sets or encode an oversized tree. Only inspect actual wire
    // children to preserve the caller's rejection categories and debit the visited prefix.
    private fun rejectOversizedTree(
        root: Asn1Element,
        operation: ResponseOperation,
    ): Nothing {
        val limits = operation.limits.structure
        val pending = ArrayDeque<Iterator<Asn1Element>>()
        pending.addLast(listOf(root).iterator())
        var remaining = limits.maxNodes
        while (pending.isNotEmpty()) {
            operation.checkpoint()
            val children = pending.last()
            if (!children.hasNext()) {
                pending.removeLast()
                continue
            }
            if (remaining == 0) rejectResponse(TimestampResponseRejection.NODE_LIMIT)
            if (pending.size > limits.maxDepth) {
                rejectResponse(TimestampResponseRejection.DEPTH_LIMIT)
            }
            remaining--
            operation.budget?.visitNode()
            val next = children.next()
            if (next is Asn1Structure) pending.addLast(next.children.asReversed().iterator())
        }
        if (root.tag != Asn1Element.Tag.SEQUENCE) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        rejectResponse(TimestampResponseRejection.MATERIALIZATION_LIMIT)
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
    val signer: CmsCertificate,
)
