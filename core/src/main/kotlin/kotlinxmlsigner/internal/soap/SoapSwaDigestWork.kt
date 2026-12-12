package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** Canonicalization selected by the configured attachment media type and character encoding. */
internal enum class SoapAttachmentMedia {
    EXCLUSIVE_XML,
    UTF8_TEXT,
    ASCII_TEXT,
    BINARY_OCTETS,
}

/** Produce the selected header block within the remaining combined byte budget. */
internal fun interface SoapSwaHeaders {
    fun canonicalize(contentId: String, limit: Int): ByteArray
}

/** Render a private working copy. The witness keeps the original transfer-decoded bytes. */
internal fun interface SoapSwaContentTransform {
    suspend fun canonicalize(
        bytes: ByteArray,
        media: SoapAttachmentMedia,
        limits: XmlLimits,
    ): ByteArray
}

/** The MIME receiver owns media admission and supplies stable transfer-decoded bytes. */
internal data class SoapSwaPart(
    val contentId: String,
    val media: SoapAttachmentMedia,
    val bytes: ByteArray,
    val completeHeaders: SoapSwaHeaders? = null,
)

internal data class SoapSwaLimits(val maxInputBytes: Int, val maxDigestBytes: Int) {
    init {
        require(maxInputBytes >= 0 && maxDigestBytes >= 0) {
            "SwA attachment budgets must be non-negative."
        }
    }
}

internal class SoapSwaAttachmentWitness(
    val contentId: String,
    val signatureUri: String,
    val media: SoapAttachmentMedia,
    val transform: SoapSwaTransform,
    private val ownedBytes: ByteArray,
) {
    fun copyBytes(): ByteArray = ownedBytes.copyOf()
}

internal class SoapSwaDigestWork(
    limits: SoapSwaLimits,
    private val xmlLimits: XmlLimits,
    private val maxReferenceBytes: Int,
    private val content: SoapSwaContentTransform,
    private val checkpoint: () -> Unit,
) {
    private var remainingInput = limits.maxInputBytes
    private var remainingDigest = limits.maxDigestBytes

    suspend fun match(
        references: List<SoapSwaReference>,
        indexes: IntArray,
        parts: List<SoapSwaPart>,
        crypto: ReferenceDigestMatcher,
    ): List<SoapSwaAttachmentWitness>? {
        val snapshots = indexes.map { index ->
            checkpoint()
            val part = parts[index]
            if (part.bytes.size > minOf(a = remainingInput, b = xmlLimits.maxInputBytes)) {
                rejectSignature(SignatureRejection.RESOURCE_BYTES_LIMIT)
            }
            remainingInput -= part.bytes.size
            part.copy(bytes = part.bytes.copyOf())
        }
        val witnesses = ArrayList<SoapSwaAttachmentWitness>()
        for (index in references.indices) {
            val part = snapshots[index]
            val reference = references[index]
            val capacity =
                minOf(a = xmlLimits.maxOutputBytes, b = maxReferenceBytes, c = remainingDigest)
            val headers =
                when (reference.transform) {
                    SoapSwaTransform.CONTENT -> byteArrayOf()
                    SoapSwaTransform.COMPLETE ->
                        requireCompleteHeaders(part)
                            .canonicalize(contentId = part.contentId, limit = capacity)
                }
            checkpoint()
            val available = remainingCapacity(capacity, headers)
            val canonical =
                content.canonicalize(
                    bytes = part.bytes.copyOf(),
                    media = part.media,
                    limits = boundedLimits(available),
                )
            checkpoint()
            val unused = remainingCapacity(available, canonical)
            remainingDigest -= capacity - unused
            val isMatch =
                crypto.matchesDigest(
                    canonicalBytes = headers + canonical,
                    expected = reference.digest,
                )
            checkpoint()
            if (!isMatch) {
                return null
            }
            witnesses.add(
                SoapSwaAttachmentWitness(
                    contentId = part.contentId,
                    signatureUri = reference.uri,
                    media = part.media,
                    transform = reference.transform,
                    ownedBytes = part.bytes,
                ),
            )
        }
        return witnesses
    }

    private fun remainingCapacity(limit: Int, bytes: ByteArray): Int {
        if (bytes.size > limit) rejectSignature(SignatureRejection.RESOURCE_BYTES_LIMIT)
        return limit - bytes.size
    }

    private fun requireCompleteHeaders(part: SoapSwaPart): SoapSwaHeaders =
        part.completeHeaders ?: rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)

    private fun boundedLimits(output: Int): XmlLimits =
        XmlLimits(
            maxInputBytes = xmlLimits.maxInputBytes,
            maxOutputBytes = output,
            maxDepth = xmlLimits.maxDepth,
            maxNodes = xmlLimits.maxNodes,
            maxAttributesPerElement = xmlLimits.maxAttributesPerElement,
            maxNamespacesPerElement = xmlLimits.maxNamespacesPerElement,
            maxTextCharacters = xmlLimits.maxTextCharacters,
        )
}
