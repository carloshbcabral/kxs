package kotlinxmlsigner.internal.xml

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import nl.adaptivity.xmlutil.EventType
import nl.adaptivity.xmlutil.Namespace
import nl.adaptivity.xmlutil.XmlException
import nl.adaptivity.xmlutil.XmlReader
import nl.adaptivity.xmlutil.xmlStreaming

/** Selected generic parser plus owned well-formedness, namespace and resource guards. */
internal object SecureXmlReader {
    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): XmlDocument = read(xml = xml, limits = limits, checkpoint = checkpoint, frame = null)

    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        frame: XmlWorkFrame?,
    ): XmlDocument =
        read(
            xml = xml,
            limits = limits,
            checkpoint = checkpoint,
            encodingCheck = null,
            frame = frame,
        )

    fun read(
        xml: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        encodingCheck: ((String?) -> Unit)?,
        frame: XmlWorkFrame?,
    ): XmlDocument {
        checkpoint()
        val prepared =
            XmlInputPreflight.prepare(
                xml = xml,
                limits = limits,
                checkpoint = checkpoint,
                frame = frame,
            )
        val builder = XmlDocumentBuilder(limits, checkpoint, frame)
        var hasCheckedEncoding = encodingCheck == null
        return ElementCursor(prepared).use { cursor ->
            val reader = cursor.reader
            while (reader.hasNext()) {
                checkpoint()
                val event = next(reader)
                if (event == EventType.START_DOCUMENT) {
                    encodingCheck?.invoke(reader.encoding)
                    hasCheckedEncoding = true
                }
                dispatch(
                    event = event,
                    reader = reader,
                    cursor = cursor,
                    builder = builder,
                    checkpoint = checkpoint,
                )
            }
            checkpoint()
            if (!hasCheckedEncoding) throw XmlProcessingException(XmlRejection.MALFORMED_XML)
            builder.document()
        }
    }

    private fun next(reader: XmlReader): EventType =
        try {
            reader.next()
        } catch (_: XmlException) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        } catch (_: IllegalArgumentException) {
            throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }

    private fun validateVersion(reader: XmlReader) {
        if (reader.version != null && reader.version != "1.0") {
            throw XmlProcessingException(XmlRejection.UNSUPPORTED_XML_VERSION)
        }
    }

    private fun knownEntityText(reader: XmlReader): String {
        if (!reader.isKnownEntity) {
            throw XmlProcessingException(XmlRejection.UNRESOLVED_ENTITY)
        }
        return reader.text
    }

    private fun dispatch(
        event: EventType,
        reader: XmlReader,
        cursor: ElementCursor,
        builder: XmlDocumentBuilder,
        checkpoint: () -> Unit,
    ) {
        when (event) {
            EventType.START_DOCUMENT -> validateVersion(reader)
            EventType.START_ELEMENT -> builder.start(cursor)
            EventType.END_ELEMENT -> builder.end(cursor)
            EventType.TEXT,
            EventType.CDSECT,
            EventType.IGNORABLE_WHITESPACE -> builder.text(reader.text)
            EventType.COMMENT -> builder.comment(reader.text)
            EventType.PROCESSING_INSTRUCTION -> builder.instruction(reader.text)
            EventType.DOCDECL -> throw XmlProcessingException(XmlRejection.DTD_FORBIDDEN)
            EventType.ENTITY_REF -> builder.text(knownEntityText(reader))
            EventType.END_DOCUMENT -> checkpoint()
            EventType.ATTRIBUTE -> throw XmlProcessingException(XmlRejection.MALFORMED_XML)
        }
    }

    // xmlutil's own Closeable does not extend Kotlin AutoCloseable on every target.
    private class ElementCursor(prepared: String) : XmlElementCursor<Namespace>, AutoCloseable {
        val reader: XmlReader = xmlStreaming.newGenericReader(prepared, expandEntities = false)

        override val namespaceDecls: List<Namespace>
            get() = reader.namespaceDecls

        override val attributeCount: Int
            get() = reader.attributeCount

        override val namespaceUri: String
            get() = reader.namespaceURI

        override val localName: String
            get() = reader.localName

        override val prefix: String
            get() = reader.prefix

        override fun close() = reader.close()

        override fun declarationPrefix(source: Namespace): String = source.prefix

        override fun declarationUri(source: Namespace): String = source.namespaceURI

        override fun getAttributeNamespace(index: Int): String = reader.getAttributeNamespace(index)

        override fun getAttributeLocalName(index: Int): String = reader.getAttributeLocalName(index)

        override fun getAttributePrefix(index: Int): String = reader.getAttributePrefix(index)

        override fun getAttributeValue(index: Int): String = reader.getAttributeValue(index)
    }
}
