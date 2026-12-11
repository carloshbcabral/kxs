package kotlinxmlsigner.verification.octets

import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlCanonicalizer

/** Shared host/Android observations; a descriptor is never an execution receipt. */
public data class OctetObservation(
    /** Stable identity of the predeclared operation and input case. */
    public val id: String,
    /** Optional canonical UTF-8 text retained by the observation. */
    public val actualUtf8: String?,
)

internal enum class OctetRoute {
    DOCUMENT_DEFAULT,
    DOCUMENT_10,
    DOCUMENT_11,
    DOCUMENT_EXCLUSIVE,
    ELEMENT_DEFAULT,
    ELEMENT_10,
    ELEMENT_11,
    ELEMENT_EXCLUSIVE;

    val isElement: Boolean
        get() =
            this == ELEMENT_DEFAULT ||
                this == ELEMENT_10 ||
                this == ELEMENT_11 ||
                this == ELEMENT_EXCLUSIVE

    val isExclusive: Boolean
        get() = this == DOCUMENT_EXCLUSIVE || this == ELEMENT_EXCLUSIVE

    val isVersion11: Boolean
        get() = this == DOCUMENT_11 || this == ELEMENT_11
}

internal data class OctetDocument(
    val id: String,
    val xml: String,
    val path: List<Int> = emptyList(),
    val prefixes: Set<String> = emptySet(),
)

private val octetWireUtf8Bom = listOf(0xEF, 0xBB, 0xBF)
private val octetWireUtf16BeBom = listOf(0xFE, 0xFF)
private val octetWireUtf16LeBom = listOf(0xFF, 0xFE)

internal enum class OctetWire(
    private val charset: Charset,
    private val bom: List<Int> = emptyList(),
    private val declaration: String? = null,
) {
    UTF8(StandardCharsets.UTF_8),
    UTF8_BOM(StandardCharsets.UTF_8, octetWireUtf8Bom),
    UTF8_DECL(StandardCharsets.UTF_8, declaration = "UTF-8"),
    UTF8_BOM_DECL(StandardCharsets.UTF_8, octetWireUtf8Bom, "UTF-8"),
    UTF16BE_BOM(StandardCharsets.UTF_16BE, octetWireUtf16BeBom),
    UTF16LE_BOM(StandardCharsets.UTF_16LE, octetWireUtf16LeBom),
    UTF16BE_BOM_GENERIC_DECL(StandardCharsets.UTF_16BE, octetWireUtf16BeBom, "UTF-16"),
    UTF16LE_BOM_GENERIC_DECL(StandardCharsets.UTF_16LE, octetWireUtf16LeBom, "UTF-16"),
    UTF16BE_DECL(StandardCharsets.UTF_16BE, declaration = "UTF-16BE"),
    UTF16LE_DECL(StandardCharsets.UTF_16LE, declaration = "UTF-16LE"),
    UTF16BE_BOM_ENDIAN_DECL(StandardCharsets.UTF_16BE, octetWireUtf16BeBom, "UTF-16BE"),
    UTF16LE_BOM_ENDIAN_DECL(StandardCharsets.UTF_16LE, octetWireUtf16LeBom, "UTF-16LE");

    fun logical(xml: String): String = (if (bom.isEmpty()) "" else "\uFEFF") + declaration(xml)

    fun bytes(xml: String): ByteArray =
        bom.map { it.toByte() }.toByteArray() + declaration(xml).toByteArray(charset)

    private fun declaration(xml: String): String =
        declaration?.let { """<?xml version="1.0" encoding="$it"?>""" }.orEmpty() + xml
}

internal suspend fun OctetRoute.fromBytes(
    canonicalizer: XmlCanonicalizer,
    xml: ByteArray,
    path: List<Int>,
    comments: Boolean,
    prefixes: Set<String>,
): ByteArray =
    when (this) {
        OctetRoute.DOCUMENT_DEFAULT -> canonicalizer.canonicalizeDocument(xml, comments)
        OctetRoute.DOCUMENT_10 ->
            canonicalizer.canonicalizeDocument(xml, CanonicalXmlVersion.XML_1_0, comments)
        OctetRoute.DOCUMENT_11 ->
            canonicalizer.canonicalizeDocument(xml, CanonicalXmlVersion.XML_1_1, comments)
        OctetRoute.DOCUMENT_EXCLUSIVE ->
            canonicalizer.canonicalizeExclusiveDocument(xml, comments, prefixes)
        OctetRoute.ELEMENT_DEFAULT -> canonicalizer.canonicalizeElement(xml, path, comments)
        OctetRoute.ELEMENT_10 ->
            canonicalizer.canonicalizeElement(
                xml = xml,
                elementPath = path,
                version = CanonicalXmlVersion.XML_1_0,
                includeComments = comments,
            )
        OctetRoute.ELEMENT_11 ->
            canonicalizer.canonicalizeElement(
                xml = xml,
                elementPath = path,
                version = CanonicalXmlVersion.XML_1_1,
                includeComments = comments,
            )
        OctetRoute.ELEMENT_EXCLUSIVE ->
            canonicalizer.canonicalizeExclusiveElement(
                xml = xml,
                elementPath = path,
                includeComments = comments,
                inclusiveNamespacePrefixes = prefixes,
            )
    }

internal suspend fun OctetRoute.fromString(
    canonicalizer: XmlCanonicalizer,
    xml: String,
    path: List<Int>,
    comments: Boolean,
    prefixes: Set<String>,
): ByteArray =
    when (this) {
        OctetRoute.DOCUMENT_DEFAULT -> canonicalizer.canonicalizeDocument(xml, comments)
        OctetRoute.DOCUMENT_10 ->
            canonicalizer.canonicalizeDocument(xml, CanonicalXmlVersion.XML_1_0, comments)
        OctetRoute.DOCUMENT_11 ->
            canonicalizer.canonicalizeDocument(xml, CanonicalXmlVersion.XML_1_1, comments)
        OctetRoute.DOCUMENT_EXCLUSIVE ->
            canonicalizer.canonicalizeExclusiveDocument(xml, comments, prefixes)
        OctetRoute.ELEMENT_DEFAULT -> canonicalizer.canonicalizeElement(xml, path, comments)
        OctetRoute.ELEMENT_10 ->
            canonicalizer.canonicalizeElement(
                xml = xml,
                elementPath = path,
                version = CanonicalXmlVersion.XML_1_0,
                includeComments = comments,
            )
        OctetRoute.ELEMENT_11 ->
            canonicalizer.canonicalizeElement(
                xml = xml,
                elementPath = path,
                version = CanonicalXmlVersion.XML_1_1,
                includeComments = comments,
            )
        OctetRoute.ELEMENT_EXCLUSIVE ->
            canonicalizer.canonicalizeExclusiveElement(
                xml = xml,
                elementPath = path,
                includeComments = comments,
                inclusiveNamespacePrefixes = prefixes,
            )
    }
