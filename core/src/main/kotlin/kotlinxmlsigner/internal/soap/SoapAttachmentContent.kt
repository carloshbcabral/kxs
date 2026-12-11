package kotlinxmlsigner.internal.soap

import java.nio.charset.CharacterCodingException
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits

/** Canonicalization selected by the configured attachment media type and character encoding. */
internal enum class SoapAttachmentMedia {
    EXCLUSIVE_XML,
    UTF8_TEXT,
    ASCII_TEXT,
    BINARY_OCTETS,
}

internal enum class SoapAttachmentContentFailure {
    INPUT_LIMIT,
    OUTPUT_LIMIT,
    INVALID_TEXT_ENCODING,
}

internal class SoapAttachmentContentException(val reason: SoapAttachmentContentFailure) :
    IllegalArgumentException("SOAP attachment content rejected: ${reason.name}.")

/**
 * The content-only SwA transform after MIME transfer decoding. The caller supplies stable octets
 * and the admitted media classification. The transform returns independent output storage.
 */
internal class SoapAttachmentContent(
    private val limits: XmlLimits,
    private val dispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val xml = XmlCanonicalizer(limits = limits, workerDispatcher = dispatcher)

    suspend fun canonicalize(
        transferDecoded: ByteArray,
        media: SoapAttachmentMedia,
    ): ByteArray =
        withContext(dispatcher) {
            ensureActive()
            if (transferDecoded.size > limits.maxInputBytes) {
                refuse(SoapAttachmentContentFailure.INPUT_LIMIT)
            }
            val content =
                when (media) {
                    SoapAttachmentMedia.BINARY_OCTETS -> {
                        checkOutput(transferDecoded.size.toLong())
                        transferDecoded.copyOf()
                    }
                    SoapAttachmentMedia.EXCLUSIVE_XML -> {
                        xml.canonicalizeExclusiveDocument(transferDecoded)
                    }
                    SoapAttachmentMedia.UTF8_TEXT -> {
                        validateUtf8(transferDecoded)
                        canonicalText(transferDecoded, currentCoroutineContext())
                    }
                    SoapAttachmentMedia.ASCII_TEXT -> {
                        if (transferDecoded.any { it < 0 }) {
                            refuse(SoapAttachmentContentFailure.INVALID_TEXT_ENCODING)
                        }
                        canonicalText(transferDecoded, currentCoroutineContext())
                    }
                }
            ensureActive()
            content
        }

    private fun canonicalText(source: ByteArray, context: CoroutineContext): ByteArray {
        val length = canonicalTextLength(source, context)
        checkOutput(length)
        val normalized = ByteArray(length.toInt())
        var index = 0
        var iterations = 0
        var written = 0
        while (index < source.size) {
            if (iterations++ % CHECKPOINT_INTERVAL == 0) context.ensureActive()
            val current = source[index++]
            if (current == CR || current == LF) {
                if (isCrLf(current, source, index)) index++
                normalized[written++] = CR
                normalized[written++] = LF
            } else {
                normalized[written++] = current
            }
        }
        return normalized
    }

    private fun checkOutput(size: Long) {
        if (size > limits.maxOutputBytes) refuse(SoapAttachmentContentFailure.OUTPUT_LIMIT)
    }
}

private const val CR: Byte = 13
private const val LF: Byte = 10
private const val CHECKPOINT_INTERVAL: Int = 4096

private fun canonicalTextLength(source: ByteArray, context: CoroutineContext): Long {
    var length = source.size.toLong()
    var index = 0
    var iterations = 0
    while (index < source.size) {
        if (iterations++ % CHECKPOINT_INTERVAL == 0) context.ensureActive()
        val current = source[index++]
        if (current != CR && current != LF) continue
        if (isCrLf(current, source, index)) {
            index++
        } else {
            length++
        }
    }
    return length
}

private fun isCrLf(current: Byte, source: ByteArray, index: Int): Boolean =
    current == CR && index < source.size && source[index] == LF

private fun validateUtf8(bytes: ByteArray) {
    try {
        bytes.decodeToString(throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        refuse(SoapAttachmentContentFailure.INVALID_TEXT_ENCODING)
    }
}

private fun refuse(reason: SoapAttachmentContentFailure): Nothing =
    throw SoapAttachmentContentException(reason)
