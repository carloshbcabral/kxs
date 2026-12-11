package kotlinxmlsigner.laboratory.ecdsainterop

import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64
import javax.xml.XMLConstants
import org.apache.xml.security.signature.XMLSignature
import org.apache.xml.security.signature.XMLSignatureInput
import org.apache.xml.security.signature.XMLSignatureNodeInput
import org.apache.xml.security.utils.resolver.ResourceResolver
import org.apache.xml.security.utils.resolver.ResourceResolverContext
import org.apache.xml.security.utils.resolver.ResourceResolverException
import org.apache.xml.security.utils.resolver.ResourceResolverSpi
import org.w3c.dom.Document
import org.w3c.dom.Element

internal const val MULTI_ORIGINAL: String = "ORIGINAL"
internal const val MULTI_FIRST_TAMPER: String = "FIRST_TARGET_TAMPER"
internal const val MULTI_LAST_TAMPER: String = "LAST_TARGET_TAMPER"
internal const val MULTI_INFO_TAMPER: String = "SIGNED_INFO_TAMPER"
internal const val MULTI_RESOLVER_REJECTIONS: Int = 8
private const val MULTI_MUTATED_TARGET: String = "oracle-mutated-target"

internal fun multiShape(document: Document, id: String): List<Element> {
    val references = multiSignedInfo(document, id)
    val root = document.documentElement
    val signature = signatureElement(document)
    val ids = multiDocumentIds(document)
    return multiTargetIds(id).mapIndexed { index, target ->
        multiReferenceShape(references[index], target)
        val ordinal =
            when (target) {
                "A" -> 0
                "B" -> 1
                else -> target.drop(1).toInt()
            }
        val body = root.children().first()
        require(body.namespaceURI == "urn:envelope" && body.localName == "Body") { "MULTI_BODY" }
        val element = body.children()[ordinal]
        require(
            element === ids[target] &&
                element.namespaceURI == "urn:payload" &&
                element.localName == if (target.startsWith("T")) "T" else target,
        ) {
            "MULTI_TARGET_LOCATION"
        }
        require(element !== root && !element.isSameNode(signature)) { "MULTI_TARGET_TOPOLOGY" }
        element.setIdAttributeNS(null, "Id", true)
        element
    }
}

private fun multiSignedInfo(document: Document, id: String): List<Element> {
    val root = document.documentElement
    require(root.namespaceURI == "urn:envelope" && root.localName == "Envelope") { "MULTI_ROOT" }
    val signature = signatureElement(document)
    require(signature.parentNode === root && root.children().last() === signature) {
        "MULTI_SIGNATURE_LOCATION"
    }
    val signatureChildren = signature.children()
    require(
        signatureChildren.map { it.namespaceURI to it.localName } ==
            listOf(DS to "SignedInfo", DS to "SignatureValue"),
    ) {
        "MULTI_SIGNATURE_CHILDREN"
    }
    val signedInfo = signatureChildren.first()
    val references = signedInfo.children().drop(2)
    require(
        signedInfo.children().map { it.namespaceURI to it.localName } ==
            listOf(DS to "CanonicalizationMethod", DS to "SignatureMethod") +
                multiTargetIds(id).map { DS to "Reference" },
    ) {
        "MULTI_SIGNED_INFO_CHILDREN"
    }
    multiAlgorithm(signedInfo.children()[0], MULTI_EXCLUSIVE)
    multiAlgorithm(signedInfo.children()[1], multiRecipe(id).second)
    return references
}

private fun multiDocumentIds(document: Document): Map<String, Element> {
    val elements = document.getElementsByTagName("*")
    val ids = linkedMapOf<String, Element>()
    for (index in 0 until elements.length) {
        val element = elements.item(index)
        check(element is Element)
        require(!element.hasAttributeNS(XMLConstants.XML_NS_URI, "base")) { "MULTI_XML_BASE" }
        if (element.hasAttributeNS(null, "Id")) {
            val value = element.getAttributeNS(null, "Id")
            require(value.isNotEmpty() && ids.put(value, element) == null) { "MULTI_DUPLICATE_ID" }
        }
    }
    return ids
}

private fun multiReferenceShape(reference: Element, target: String): Unit {
    require(
        reference.getAttribute("URI") == "#$target" &&
            reference.attributes.length == 1 &&
            reference.children().map { it.namespaceURI to it.localName } ==
                listOf(DS to "Transforms", DS to "DigestMethod", DS to "DigestValue"),
    ) {
        "MULTI_REFERENCE_SHAPE"
    }
    val transforms = reference.children()[0]
    require(
        transforms.attributes.length == 0 &&
            transforms.children().size == 1 &&
            transforms.children().single().namespaceURI == DS &&
            transforms.children().single().localName == "Transform",
    ) {
        "MULTI_TRANSFORMS"
    }
    multiAlgorithm(transforms.children().single(), MULTI_EXCLUSIVE)
    multiAlgorithm(reference.children()[1], MULTI_SHA256)
    val digest = reference.children()[2]
    require(
        digest.attributes.length == 0 &&
            digest.children().isEmpty() &&
            digest.textContent.matches(Regex("[A-Za-z0-9+/]{43}=")),
    ) {
        "MULTI_DIGEST"
    }
}

private fun multiAlgorithm(element: Element, uri: String): Unit {
    require(element.getAttribute("Algorithm") == uri && element.children().isEmpty()) {
        "MULTI_ALGORITHM"
    }
    for (index in 0 until element.attributes.length) {
        val attribute = element.attributes.item(index)
        require(
            attribute.nodeName == "Algorithm" ||
                attribute.namespaceURI == XMLConstants.XMLNS_ATTRIBUTE_NS_URI,
        ) {
            "MULTI_ALGORITHM_PARAMETER"
        }
    }
}

internal fun multiObservation(
    id: String,
    original: ByteArray,
    key: PublicKey,
    scenario: String,
): List<String> {
    val document = parseXml(original)
    val targets = multiShape(document, id)
    multiMutation(document, targets, scenario)
    val signature = XMLSignature(signatureElement(document), "", true)
    signature.addResourceResolver(MultiClosedResolver(multiTargetIds(id).zip(targets).toMap()))
    require(signature.signedInfo.length == targets.size) { "MULTI_NATIVE_REFERENCE_COUNT" }
    return multiNativeFacts(
        signature = signature,
        targetCount = targets.size,
        key = key,
        scenario = scenario,
    )
}

private fun multiMutation(document: Document, targets: List<Element>, scenario: String): Unit {
    when (scenario) {
        MULTI_ORIGINAL -> {
            // The original DOM remains unchanged.
        }
        MULTI_FIRST_TAMPER -> {
            targets.first().appendChild(document.createTextNode(MULTI_MUTATED_TARGET))
        }
        MULTI_LAST_TAMPER -> {
            require(targets.size > 1)
            targets.last().appendChild(document.createTextNode(MULTI_MUTATED_TARGET))
        }
        MULTI_INFO_TAMPER -> {
            val signedInfo = signatureElement(document).child(namespace = DS, local = "SignedInfo")
            require(!signedInfo.hasAttributeNS(null, "Id")) { "MULTI_EXISTING_SIGNED_INFO_ID" }
            signedInfo.setAttributeNS(null, "Id", "oracle-mutated-signedinfo")
        }
        else -> {
            error("MULTI_SCENARIO")
        }
    }
}

private fun multiNativeFacts(
    signature: XMLSignature,
    targetCount: Int,
    key: PublicKey,
    scenario: String,
): List<String> {
    val signedInfo = signature.signedInfo
    val canonical = signedInfo.canonicalizedOctetStream
    val algorithm = signedInfo.signatureAlgorithm
    algorithm.initVerify(key)
    algorithm.update(canonical)
    val isSignatureValid = algorithm.verify(signature.signatureValue)
    val indices = 0 until targetCount
    val references = indices.map { signedInfo.item(it).verify() }
    val actualDigests = indices.map { index ->
        Base64.getEncoder()
            .encodeToString(
                MessageDigest.getInstance("SHA-256").digest(signedInfo.item(index).referencedBytes),
            )
    }
    val expectedDigests = indices.map { index ->
        Base64.getEncoder().encodeToString(signedInfo.item(index).digestValue)
    }
    val isFullValid = signature.checkSignatureValue(key)
    val expected = indices.map { index ->
        !((scenario == MULTI_FIRST_TAMPER && index == 0) ||
            (scenario == MULTI_LAST_TAMPER && index == targetCount - 1))
    }
    check(
        isSignatureValid == (scenario != MULTI_INFO_TAMPER) &&
            references == expected &&
            isFullValid == (scenario == MULTI_ORIGINAL),
    ) {
        "MULTI_NATIVE_BOOLEAN"
    }
    check(references == expectedDigests.indices.map { expectedDigests[it] == actualDigests[it] }) {
        "MULTI_NATIVE_DIGEST_CORRELATION"
    }
    return listOf(
        isSignatureValid.toString(),
        references.joinToString(","),
        isFullValid.toString(),
        expectedDigests.joinToString(","),
        actualDigests.joinToString(","),
        multiHash(canonical),
        multiHash(signature.signatureValue),
    )
}

/** Claims every request, so rejected URIs cannot fall through to global resolvers. */
private class MultiClosedResolver(private val targets: Map<String, Element>) :
    ResourceResolverSpi() {
    override fun engineCanResolveURI(context: ResourceResolverContext): Boolean = true

    override fun engineResolveURI(context: ResourceResolverContext): XMLSignatureInput {
        val target =
            targets[context.uriToResolve?.removePrefix("#")]
                ?: throw ResourceResolverException(
                    "utils.resolver.noClass",
                    arrayOf(context.uriToResolve, context.baseUri),
                    context.uriToResolve,
                    context.baseUri,
                )
        val hasMatchingUri =
            context.uriToResolve == "#${target.getAttribute("Id")}" && context.baseUri == ""
        if (
            !hasMatchingUri ||
                !context.secureValidation ||
                context.attr.ownerDocument !== target.ownerDocument
        ) {
            throw ResourceResolverException(
                "utils.resolver.noClass",
                arrayOf(context.uriToResolve, context.baseUri),
                context.uriToResolve,
                context.baseUri,
            )
        }
        val input = XMLSignatureNodeInput(target)
        input.setSecureValidation(true)
        input.setExcludeComments(true)
        input.setMIMEType("text/xml")
        input.setSourceURI(context.uriToResolve)
        return input
    }
}

internal fun multiResolverControls(): Unit {
    val document = parseXml("""<control Id="A"/>""".toByteArray(Charsets.UTF_8))
    val resolver = MultiClosedResolver(mapOf("A" to document.documentElement))
    val unknown =
        listOf(
            "",
            "#missing",
            "#xpointer(id('A'))",
            "https://127.0.0.1:1/never-fetch",
            "file:///multireference-never-open",
            null,
        )
    val contexts =
        unknown.map { uri ->
            val attribute = uri?.let { value ->
                val created = document.createAttribute("URI")
                created.value = value
                created
            }
            ResourceResolverContext(attribute, "", true)
        } +
            listOf(false, true).map { isSecure ->
                val attribute = document.createAttribute("URI")
                attribute.value = "#A"
                ResourceResolverContext(
                    attribute,
                    if (isSecure) "urn:forbidden-base" else "",
                    isSecure,
                )
            }
    check(contexts.size == MULTI_RESOLVER_REJECTIONS)
    for (context in contexts) {
        var isRejected = false
        try {
            ResourceResolver.resolve(listOf(resolver), context)
        } catch (_: ResourceResolverException) {
            isRejected = true
        }
        check(isRejected) { "MULTI_CLOSED_RESOLVER_CONTROL" }
    }
}
