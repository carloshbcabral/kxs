package kotlinxmlsigner.verification.fiscalextension.mdfe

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
import kotlinxmlsigner.XmlExpandedName
import org.w3c.dom.Element

private const val INFORMATION_NAME = "infMDFe"
private const val MDFE_NAMESPACE = "http://www.portalfiscal.inf.br/mdfe"

internal val mdfeRootName: XmlExpandedName =
    XmlExpandedName(namespaceUri = MDFE_NAMESPACE, localName = "MDFe")
internal val mdfeInformationName: XmlExpandedName =
    XmlExpandedName(namespaceUri = MDFE_NAMESPACE, localName = INFORMATION_NAME)

internal fun verifyMdfeIndependent(
    unsigned: String,
    signed: String,
    accessKey: String,
    certificate: X509Certificate,
    expectSupplement: Boolean = true,
) {
    val unsignedRoot = readRoot(unsigned)
    val signedRoot = readRoot(signed)
    val unsignedChildren = unsignedRoot.elements()
    val signedChildren = signedRoot.elements()
    val expectedChildren =
        if (expectSupplement) listOf(INFORMATION_NAME, "infMDFeSupl") else listOf(INFORMATION_NAME)
    check(unsignedChildren.map(Element::getLocalName) == expectedChildren)
    check(signedChildren.map(Element::getLocalName) == expectedChildren + "Signature")
    check(
        unsignedChildren.zip(signedChildren).all { (original, actual) ->
            original.isEqualNode(actual)
        },
    )
    val signature = signedChildren.last()
    val information = signedChildren.first()
    val id = "MDFe$accessKey"
    check(information.getAttribute("Id") == id)
    assertFixedMdfeSignature(signature, id, certificate)
    checkWithDomProvider(
        signature = signature,
        information = information,
        id = id,
        certificate = certificate,
    )
}

private fun readRoot(xml: String): Element {
    val factory = DocumentBuilderFactory.newDefaultNSInstance()
    factory.isCoalescing = true
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    val document = xml.byteInputStream().use { input -> factory.newDocumentBuilder().parse(input) }
    return document.documentElement.also { root ->
        check(root.namespaceURI == MDFE_NAMESPACE && root.localName == "MDFe")
    }
}

private fun assertFixedMdfeSignature(signature: Element, id: String, certificate: X509Certificate) {
    check(signature.namespaceURI == XMLSignature.XMLNS)
    val signedInfo = signature.signatureChild("SignedInfo")
    check(
        signedInfo.signatureChild("CanonicalizationMethod").algorithm() ==
            CanonicalizationMethod.INCLUSIVE,
    )
    check(signedInfo.signatureChild("SignatureMethod").algorithm() == SignatureMethod.RSA_SHA1)
    val reference = signedInfo.signatureChild("Reference")
    check(reference.getAttribute("URI") == "#$id")
    check(reference.signatureChild("DigestMethod").algorithm() == DigestMethod.SHA1)
    val transforms = reference.signatureChild("Transforms").elements()
    check(transforms.all { it.localName == "Transform" && it.namespaceURI == XMLSignature.XMLNS })
    check(
        transforms.map(Element::algorithm) ==
            listOf(Transform.ENVELOPED, CanonicalizationMethod.INCLUSIVE),
    )
    val encoded =
        signature
            .signatureChild("KeyInfo")
            .signatureChild("X509Data")
            .signatureChild("X509Certificate")
    check(Base64.getMimeDecoder().decode(encoded.textContent).contentEquals(certificate.encoded))
}

private fun checkWithDomProvider(
    signature: Element,
    information: Element,
    id: String,
    certificate: X509Certificate,
) {
    val factory = XMLSignatureFactory.getInstance("DOM")
    val context = DOMValidateContext(certificate.publicKey, signature)
    context.setIdAttributeNS(information, null, "Id")
    context.uriDereferencer = URIDereferencer { reference, state ->
        check(reference.uri == "#$id")
        factory.uriDereferencer.dereference(reference, state)
    }
    // Confined to this local, checked MDF-e legacy algorithm profile and explicit public pin.
    context.setProperty("org.jcp.xml.dsig.secureValidation", false)
    val result = factory.unmarshalXMLSignature(context)
    check(result.signedInfo.references.single().uri == "#$id")
    check(result.validate(context))
}

private fun Element.algorithm(): String = getAttribute("Algorithm")

private fun Element.signatureChild(name: String): Element =
    elements().single { it.localName == name && it.namespaceURI == XMLSignature.XMLNS }

private fun Element.elements(): List<Element> =
    (0 until childNodes.length).mapNotNull { childNodes.item(it) as? Element }
