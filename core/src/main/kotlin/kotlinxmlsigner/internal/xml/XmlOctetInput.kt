package kotlinxmlsigner.internal.xml

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharsetDecoder
import java.nio.charset.CodingErrorAction
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Owns bounded wire bytes and delegates all character decoding to the Android platform. */
internal object XmlOctetInput {
    private const val COPY_CHUNK: Int = 4_096
    private const val DECODE_CHUNK: Int = 2_048

    fun snapshot(xml: ByteArray, maximum: Int, checkpoint: () -> Unit): ByteArray {
        checkpoint()
        if (xml.size > maximum) throw XmlProcessingException(XmlRejection.INPUT_LIMIT)
        val owned = ByteArray(xml.size)
        var offset = 0
        while (offset < xml.size) {
            checkpoint()
            val end = offset + minOf(a = COPY_CHUNK, b = xml.size - offset)
            xml.copyInto(
                destination = owned,
                destinationOffset = offset,
                startIndex = offset,
                endIndex = end,
            )
            offset = end
        }
        checkpoint()
        return owned
    }

    fun read(
        owned: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        frame: XmlWorkFrame? = null,
    ): XmlDocument {
        checkpoint()
        val format = XmlOctetFormat.detect(owned)
        val xml = decode(owned = owned, decoder = format.decoder(), checkpoint = checkpoint)
        return SecureXmlReader.read(
            xml = xml,
            limits = limits,
            checkpoint = checkpoint,
            encodingCheck = format::requireDeclaration,
            frame = frame,
        )
    }

    private fun decode(
        owned: ByteArray,
        decoder: CharsetDecoder,
        checkpoint: () -> Unit,
    ): String {
        decoder.onMalformedInput(CodingErrorAction.REPORT)
        decoder.onUnmappableCharacter(CodingErrorAction.REPORT)
        val input = ByteBuffer.wrap(owned).asReadOnlyBuffer()
        val output = CharBuffer.allocate(DECODE_CHUNK)
        val result = StringBuilder(minOf(a = owned.size, b = DECODE_CHUNK))
        while (true) {
            checkpoint()
            val status = decoder.decode(input, output, true)
            if (status.isError) malformed()
            drain(output = output, result = result)
            if (status.isUnderflow) break
        }
        while (true) {
            checkpoint()
            val status = decoder.flush(output)
            if (status.isError) malformed()
            drain(output = output, result = result)
            if (status.isUnderflow) break
        }
        checkpoint()
        return result.toString()
    }

    private fun drain(output: CharBuffer, result: StringBuilder) {
        output.flip()
        result.append(output)
        output.clear()
    }

    private fun malformed(): Nothing = throw XmlProcessingException(XmlRejection.MALFORMED_XML)
}
