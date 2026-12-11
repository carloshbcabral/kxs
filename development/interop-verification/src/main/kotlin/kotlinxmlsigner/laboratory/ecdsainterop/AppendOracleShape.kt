package kotlinxmlsigner.laboratory.ecdsainterop

import java.util.ArrayDeque
import java.util.Base64
import javax.xml.XMLConstants
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node

private const val APPEND_DIGEST_A: String = "hKKmakvo3jXQJJeLRSDnfzOJjG2zmvQe5SJbDmoZsvM="
private const val APPEND_DIGEST_B: String = "ksoKVAMYy88XJDGUSnX6QjXBfAh/nYhNq73DRhJLB1U="
private const val APPEND_RSA_SIGNATURE_BYTES: Int = 256
private const val APPEND_BITS_PER_BYTE: Int = 8
private const val APPEND_ROOT_ELEMENT_CHILDREN: Int = 3

internal fun appendShape(document: Document, recipe: AppendOracleRecipe): List<List<Element>> {
    appendDocumentBound(document)
    val root = document.documentElement
    require(root.namespaceURI == APPEND_ENV && root.localName == "Envelope") { "APPEND_ROOT" }
    val rootChildren = root.children()
    require(
        rootChildren.size == APPEND_ROOT_ELEMENT_CHILDREN &&
            rootChildren.first().namespaceURI == APPEND_ENV &&
            rootChildren.first().localName == "Body",
    ) {
        "APPEND_ROOT_CHILDREN"
    }
    val signatures = document.getElementsByTagNameNS(DS, "Signature")
    require(signatures.length == APPEND_SIGNATURES) { "APPEND_SIGNATURE_COHORT" }
    val ids = appendIdIndex(document)
    return recipe.signers.mapIndexed { index, signer ->
        val selected = rootChildren[index + 1]
        require(
            selected.namespaceURI == DS &&
                selected.localName == "Signature" &&
                signatures.item(index) === selected,
        ) {
            "APPEND_SIGNATURE_SELECTOR"
        }
        appendSignatureShape(selected, signer)
        signer.targets.map { id ->
            val ordinal = if (id == "A") 0 else 1
            val target = rootChildren.first().children().getOrNull(ordinal)
            require(
                target != null &&
                    target === ids[id] &&
                    target.namespaceURI == APPEND_PAYLOAD &&
                    target.localName == id,
            ) {
                "APPEND_TARGET_LOCATION"
            }
            target.setIdAttributeNS(null, "Id", true)
            target
        }
    }
}

private fun appendDocumentBound(document: Document): Unit {
    val pending = ArrayDeque<Pair<Node, Int>>()
    pending.add(document to 0)
    var count = 0
    while (pending.isNotEmpty()) {
        val (node, depth) = pending.removeFirst()
        count += 1
        require(count <= APPEND_MAX_NODES && depth <= APPEND_MAX_DEPTH) { "APPEND_DOM_LIMIT" }
        for (index in 0 until node.childNodes.length) {
            pending.addLast(node.childNodes.item(index) to depth + 1)
        }
    }
}

private fun appendIdIndex(document: Document): Map<String, Element> {
    val ids = linkedMapOf<String, Element>()
    val elements = document.getElementsByTagName("*")
    for (index in 0 until elements.length) {
        val element = elements.item(index)
        check(element is Element)
        require(!element.hasAttributeNS(XMLConstants.XML_NS_URI, "base")) { "APPEND_XML_BASE" }
        if (element.hasAttributeNS(null, "Id")) {
            val id = element.getAttributeNS(null, "Id")
            require(id.isNotEmpty() && ids.put(id, element) == null) { "APPEND_DUPLICATE_ID" }
        }
    }
    return ids
}

private fun appendSignatureShape(signature: Element, signer: AppendOracleSigner): Unit {
    appendAttributes(signature, emptySet())
    val children = signature.children()
    require(
        children.map { it.namespaceURI to it.localName } ==
            listOf(DS to "SignedInfo", DS to "SignatureValue"),
    ) {
        "APPEND_SIGNATURE_CHILDREN"
    }
    val signedInfo = children.first()
    appendAttributes(signedInfo, emptySet())
    val fields = signedInfo.children()
    require(
        fields.map { it.namespaceURI to it.localName } ==
            listOf(DS to "CanonicalizationMethod", DS to "SignatureMethod") +
                signer.targets.map { DS to "Reference" },
    ) {
        "APPEND_SIGNED_INFO_CHILDREN"
    }
    appendAlgorithm(fields[0], MULTI_EXCLUSIVE)
    appendAlgorithm(fields[1], signer.method)
    signer.targets.forEachIndexed { index, id -> appendReferenceShape(fields[index + 2], id) }
    val value = children[1]
    appendAttributes(value, emptySet())
    require(value.children().isEmpty()) { "APPEND_SIGNATURE_VALUE" }
    val decoded = Base64.getDecoder().decode(value.textContent)
    val size =
        if (signer.role.startsWith("EC_")) {
            2 *
                ((signer.role.split('_')[1].toInt() + APPEND_BITS_PER_BYTE - 1) /
                    APPEND_BITS_PER_BYTE)
        } else {
            APPEND_RSA_SIGNATURE_BYTES
        }
    require(
        decoded.size == size && Base64.getEncoder().encodeToString(decoded) == value.textContent,
    ) {
        "APPEND_SIGNATURE_VALUE"
    }
}

private fun appendReferenceShape(reference: Element, id: String): Unit {
    appendAttributes(reference, setOf("URI"))
    require(
        reference.getAttribute("URI") == "#$id" &&
            reference.children().map {
                it.namespaceURI to it.localName
            } == listOf(DS to "Transforms", DS to "DigestMethod", DS to "DigestValue"),
    ) {
        "APPEND_REFERENCE_SHAPE"
    }
    val transforms = reference.children()[0]
    appendAttributes(transforms, emptySet())
    require(
        transforms.children().map { it.namespaceURI to it.localName } == listOf(DS to "Transform"),
    ) {
        "APPEND_TRANSFORMS"
    }
    appendAlgorithm(transforms.children().single(), MULTI_EXCLUSIVE)
    appendAlgorithm(reference.children()[1], MULTI_SHA256)
    val digest = reference.children()[2]
    appendAttributes(digest, emptySet())
    require(
        digest.children().isEmpty() &&
            digest.textContent == if (id == "A") APPEND_DIGEST_A else APPEND_DIGEST_B,
    ) {
        "APPEND_DIGEST_VALUE"
    }
}

private fun appendAlgorithm(element: Element, uri: String): Unit {
    appendAttributes(element, setOf("Algorithm"))
    require(element.getAttribute("Algorithm") == uri && element.children().isEmpty()) {
        "APPEND_ALGORITHM_PARAMETERS"
    }
}

private fun appendAttributes(element: Element, allowed: Set<String>): Unit {
    val actual = mutableSetOf<String>()
    for (index in 0 until element.attributes.length) {
        val attribute = element.attributes.item(index)
        if (attribute.namespaceURI != XMLConstants.XMLNS_ATTRIBUTE_NS_URI) {
            require(attribute.namespaceURI.isNullOrEmpty() && attribute.nodeName in allowed) {
                "APPEND_ATTRIBUTE"
            }
            actual.add(attribute.nodeName)
        }
    }
    require(actual == allowed) { "APPEND_ATTRIBUTE" }
}
