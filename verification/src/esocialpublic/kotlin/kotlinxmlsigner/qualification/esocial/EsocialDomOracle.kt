package kotlinxmlsigner.qualification.esocial

import java.security.cert.X509Certificate
import java.util.Base64
import javax.xml.XMLConstants
import javax.xml.crypto.URIDereferencer
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignature
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element

private const val EVENT_NAMESPACE =
    "http://www.esocial.gov.br/schema/evt/evtInfoEmpregador/v_S_01_03_00"
private const val SIGNATURE_NAMESPACE = XMLSignature.XMLNS
private const val SIGNATURE_NAME = "Signature"

internal fun verifyWithIndependentDom(
    unsigned: String,
    signed: String,
    expectedId: String,
    certificate: X509Certificate,
) {
    val original = xml(unsigned).documentElement
    val root = xml(signed).documentElement
    check(
        root.localName == "eSocial" && root.namespaceURI == EVENT_NAMESPACE && root.prefix == null,
    )
    val (information, signature) = root.elements().also { check(it.size == 2) }
    check(
        information.isEqualNode(original.elements().single()) &&
            information.getAttribute("Id") == expectedId,
    )
    check(
        signature.localName == SIGNATURE_NAME &&
            signature.namespaceURI == SIGNATURE_NAMESPACE &&
            signature.prefix == null,
    )
    val leaf = signature.getElementsByTagNameNS(SIGNATURE_NAMESPACE, "X509Certificate")
    check(
        leaf.length == 1 &&
            Base64.getMimeDecoder()
                .decode(leaf.item(0).textContent)
                .contentEquals(certificate.encoded),
    )
    val factory = XMLSignatureFactory.getInstance("DOM")
    val context = DOMValidateContext(certificate.publicKey, signature)
    context.setProperty("org.jcp.xml.dsig.secureValidation", true)
    context.uriDereferencer = URIDereferencer { reference, callContext ->
        check(reference.uri == "")
        factory.uriDereferencer.dereference(reference, callContext)
    }
    val parsed = factory.unmarshalXMLSignature(context)
    val info = parsed.signedInfo
    val reference = info.references.single()
    check(info.canonicalizationMethod.algorithm == CanonicalizationMethod.INCLUSIVE)
    check(info.signatureMethod.algorithm == SignatureMethod.RSA_SHA256)
    check(reference.uri == "" && reference.digestMethod.algorithm == DigestMethod.SHA256)
    check(
        reference.transforms.map { it.algorithm } ==
            listOf(Transform.ENVELOPED, CanonicalizationMethod.INCLUSIVE),
    )
    check(parsed.validate(context))
}

private fun xml(value: String): Document {
    val factory = DocumentBuilderFactory.newInstance()
    factory.isNamespaceAware = true
    factory.isExpandEntityReferences = false
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    return value.byteInputStream().use { factory.newDocumentBuilder().parse(it) }
}

private fun Element.elements(): List<Element> =
    (0 until childNodes.length).mapNotNull { childNodes.item(it) as? Element }
