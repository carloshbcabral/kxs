package kotlinxmlsigner.privatefixtures.creationpreflight

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.PublicKey
import javax.xml.XMLConstants
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.parsers.DocumentBuilderFactory

internal data class CreationCanonicalInputs(val reference: ByteArray, val signedInfo: ByteArray) {
    val generationBytes: Int
        get() {
            val total = reference.size.toLong() + signedInfo.size.toLong()
            check(total > 0 && total <= Int.MAX_VALUE / CANONICAL_PASSES)
            return total.toInt()
        }
}

internal const val CANONICAL_PASSES: Int = 2
private const val MAXIMUM_COMPONENT_BYTES: Int = 8_192
private const val DSIG_NAMESPACE: String = "http://www.w3.org/2000/09/xmldsig#"

/** Uses only public JSR105 cached streams; no product writer computes these expected inputs. */
internal fun creationCanonicalInputs(xml: String, key: PublicKey): CreationCanonicalInputs {
    val factory = DocumentBuilderFactory.newInstance()
    factory.isNamespaceAware = true
    factory.isXIncludeAware = false
    factory.isExpandEntityReferences = false
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    val document = factory.newDocumentBuilder().parse(ByteArrayInputStream(xml.encodeToByteArray()))
    val signatures = document.getElementsByTagNameNS(DSIG_NAMESPACE, "Signature")
    check(signatures.length == 1)
    val context = DOMValidateContext(key, signatures.item(0))
    context.setProperty("javax.xml.crypto.dsig.cacheReference", true)
    val signature = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context)
    check(signature.validate(context))
    val references = signature.signedInfo.references
    check(references.size == 1 && references.single().uri.isEmpty())
    val reference = readBounded(checkNotNull(references.single().digestInputStream))
    val signedInfo = readBounded(checkNotNull(signature.signedInfo.canonicalizedData))
    check(reference.decodeToString(throwOnInvalidSequence = true) == "<r></r>")
    return CreationCanonicalInputs(reference = reference, signedInfo = signedInfo)
}

private fun readBounded(input: InputStream): ByteArray = input.use { stream ->
    val bytes = stream.readNBytes(MAXIMUM_COMPONENT_BYTES + 1)
    check(bytes.isNotEmpty() && bytes.size <= MAXIMUM_COMPONENT_BYTES && stream.read() == -1)
    bytes
}
