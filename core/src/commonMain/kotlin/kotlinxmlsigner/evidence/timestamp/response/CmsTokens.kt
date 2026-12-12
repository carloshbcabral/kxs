package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.CryptoPrimitives
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.OptimalSignatures
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.crypto.SignaturePrimitives
import kotlinxmlsigner.internal.crypto.checkDerBounds

/**
 * Signed CMS content and selected certificate only. Neither a trusted signer nor a trusted time.
 */
internal data class VerifiedCmsToken(val content: ByteArray, val signerDer: ByteArray)

internal class CmsTokens(
    private val limits: TimestampResponseLimits = TimestampResponseLimits(),
    private val budget: PairedTimestampBudget? = null,
    private val primitives: CryptoPrimitives = OptimalCryptoPrimitives,
    private val signatures: SignaturePrimitives = OptimalSignatures,
    private val checkpoint: () -> Unit = {},
) {
    /** Parse the signed assertion without authenticating it. */
    fun read(bytes: ByteArray): ParsedCmsToken = read(snapshot(bytes), operation(emptyList()))

    /**
     * Always authenticate the original bytes. Never consume a mutable parse result from a caller.
     */
    fun verify(bytes: ByteArray, certificates: List<ByteArray> = emptyList()): VerifiedCmsToken {
        val snapshot = snapshot(bytes)
        val operation = operation(certificates)
        val token = read(snapshot, operation)
        val candidate = CmsCertificates.select(token, operation)
        CmsSignature.verify(
            token = token,
            certificate = candidate,
            operation = operation,
            primitives = signatures,
        )
        checkpoint()
        return VerifiedCmsToken(content = token.envelope.content, signerDer = candidate.der)
    }

    private fun snapshot(bytes: ByteArray): ByteArray {
        if (bytes.size > limits.maxTokenBytes) {
            rejectResponse(TimestampResponseRejection.TOKEN_LIMIT)
        }
        return bytes.copyOf()
    }

    private fun operation(certificates: List<ByteArray>) =
        ResponseOperation(
            limits = limits,
            checkpoint = checkpoint,
            certificates = CmsCertificates.capture(certificates, limits.certificates, budget),
            budget = budget,
            digests = ReferenceDigests(primitives, checkpoint),
        )

    private fun read(snapshot: ByteArray, operation: ResponseOperation): ParsedCmsToken {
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
