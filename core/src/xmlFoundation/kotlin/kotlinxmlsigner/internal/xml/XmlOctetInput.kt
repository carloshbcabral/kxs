package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/** Owns bounded wire bytes and applies the encoding declaration to the decoded document. */
internal object XmlOctetInput {
    private const val COPY_CHUNK: Int = 4_096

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
        val xml = format.encoding.decode(owned, checkpoint)
        return SecureXmlReader.read(
            xml = xml,
            limits = limits,
            checkpoint = checkpoint,
            encodingCheck = format::requireDeclaration,
            frame = frame,
        )
    }
}
