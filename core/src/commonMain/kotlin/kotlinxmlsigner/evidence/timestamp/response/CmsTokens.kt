package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.CryptoPrimitives
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.checkDerBounds

/** Decode the signed assertion without granting authenticity, identity or trusted time. */
internal class CmsTokens(
    private val limits: TimestampResponseLimits = TimestampResponseLimits(),
    private val budget: PairedTimestampBudget? = null,
    private val primitives: CryptoPrimitives = OptimalCryptoPrimitives,
    private val checkpoint: () -> Unit = {},
) {
    fun read(bytes: ByteArray): ParsedCmsToken {
        if (bytes.size > limits.maxTokenBytes) {
            rejectResponse(TimestampResponseRejection.TOKEN_LIMIT)
        }
        val snapshot = bytes.copyOf()
        checkpoint()
        val token =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Element.parse(snapshot, limit = snapshot.size.toLong())
            }
        // Bound inferred OCTET STRING children separately from the shared wire-node accounting.
        token.checkDerBounds(
            maxNodes = MATERIALIZED_NODES,
            maxDepth = MATERIALIZED_DEPTH,
            checkpoint = checkpoint,
        ) {
            rejectResponse(TimestampResponseRejection.MATERIALIZATION_LIMIT)
        }
        ResponseWireGuard.check(
            root = token,
            limits = limits.structure,
            checkpoint = checkpoint,
            budget = budget,
        )
        val encoded =
            ResponseDer.encoded(token, limits.maxTokenBytes, TimestampResponseRejection.TOKEN_LIMIT)
        if (!encoded.contentEquals(snapshot)) rejectResponse(TimestampResponseRejection.INVALID_DER)
        val operation =
            ResponseOperation(
                limits = limits,
                checkpoint = checkpoint,
                certificates = emptyList(),
                budget = budget,
                digests = ReferenceDigests(primitives, checkpoint),
            )
        val envelope = CmsEnvelopeSchema.read(token, operation)
        val attributes = CmsAttributesSchema.read(envelope.signer, envelope.content, operation)
        checkpoint()
        return ParsedCmsToken(envelope, attributes)
    }

    private companion object {
        const val MATERIALIZED_NODES = 8_192
        const val MATERIALIZED_DEPTH = 64
    }
}
