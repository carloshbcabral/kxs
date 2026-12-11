package kotlinxmlsigner.laboratory.ecdsainterop

import java.io.ByteArrayInputStream
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.SAXException
import org.xml.sax.SAXParseException
import org.xml.sax.helpers.DefaultHandler

internal const val DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val EC11: String = "http://www.w3.org/2009/xmldsig11#"
internal const val LEGACY_EC: String = "http://www.w3.org/2001/04/xmldsig-more#"
internal const val C14N: String = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"

internal fun parseXml(bytes: ByteArray): Document {
    val factory = DocumentBuilderFactory.newDefaultNSInstance()
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
    factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
    factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    factory.isXIncludeAware = false
    factory.isExpandEntityReferences = false
    val builder = factory.newDocumentBuilder()
    builder.setEntityResolver { _, _ -> throw SAXException("External entity forbidden.") }
    builder.setErrorHandler(RejectingXmlErrors())
    return builder.parse(ByteArrayInputStream(bytes))
}

private class RejectingXmlErrors : DefaultHandler() {
    override fun error(failure: SAXParseException): Nothing = throw failure

    override fun fatalError(failure: SAXParseException): Nothing = throw failure
}

internal fun parserControls() {
    val inputs =
        listOf(
            """<!DOCTYPE a [<!ENTITY x "forbidden">]><a>&x;</a>""",
            """<!DOCTYPE a SYSTEM "urn:forbidden-external"><a/>""",
        )
    for (xml in inputs) {
        var isRejected = false
        try {
            parseXml(xml.toByteArray(Charsets.UTF_8))
        } catch (_: SAXException) {
            isRejected = true
        }
        check(isRejected)
    }
}

internal fun Element.children(): List<Element> = buildList {
    for (index in 0 until childNodes.length) {
        val child = childNodes.item(index)
        if (child.nodeType == Node.ELEMENT_NODE) {
            check(child is Element)
            add(child)
        }
    }
}

internal fun Element.child(namespace: String, local: String): Element =
    children().single { it.namespaceURI == namespace && it.localName == local }

internal fun signatureElement(document: Document): Element {
    val matches = document.getElementsByTagNameNS(DS, "Signature")
    check(matches.length == 1)
    val value = matches.item(0)
    check(value is Element)
    return value
}
