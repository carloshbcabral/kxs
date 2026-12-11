package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val SOAP_11 = "http://schemas.xmlsoap.org/soap/envelope/"
internal const val SOAP_12 = "http://www.w3.org/2003/05/soap-envelope"
internal const val WSU =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
internal const val WSSE =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
private const val ULTIMATE_RECEIVER = "$SOAP_12/role/ultimateReceiver"
private const val NONE = "$SOAP_12/role/none"

internal data class SoapPart(val node: XmlNodeKey, val id: String)

internal data class SoapSignatureTargets(
    val signature: XmlNodeKey,
    val body: SoapPart,
    val timestamp: SoapPart?,
    val headers: Map<XmlExpandedName, SoapPart>,
)

internal data class UnsignedSoapParts(
    val security: XmlNodeKey,
    val body: SoapPart,
    val timestamp: SoapPart?,
    val headers: Map<XmlExpandedName, SoapPart>,
)

private data class SoapMessageLocation(
    val namespace: String,
    val recipient: String?,
    val header: XmlNodeKey,
    val body: XmlNodeKey,
    val security: XmlNodeKey,
)

/** Selects the signature and required SOAP parts in the same bounded snapshot. */
internal class SoapSignatureLayout(private val tree: SignatureTree) {
    fun select(
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): SoapSignatureTargets {
        val location = locate(expectedTarget)
        val securityChildren = tree.elements(location.security)
        val signature =
            securityChildren.singleOrNull { child ->
                tree.isElement(child, localName = "Signature")
            } ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        val parts =
            parts(
                location = location,
                securityChildren = securityChildren,
                requiresTimestamp = requiresTimestamp,
                requiredHeaders = requiredHeaders,
            )
        return SoapSignatureTargets(
            signature = signature,
            body = parts.body,
            timestamp = parts.timestamp,
            headers = parts.headers,
        )
    }

    fun selectUnsigned(
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): UnsignedSoapParts {
        val location = locate(expectedTarget)
        return parts(
            location = location,
            securityChildren = tree.elements(location.security),
            requiresTimestamp = requiresTimestamp,
            requiredHeaders = requiredHeaders,
        )
    }

    private fun locate(expectedTarget: String?): SoapMessageLocation {
        if (
            expectedTarget != null &&
                (expectedTarget.length > tree.work.limits.maxUriUtf8Bytes ||
                    expectedTarget.isBlank())
        ) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        val root = tree.snapshot.rootKey
        val namespace = tree.snapshot.element(root).name.namespaceUri
        if (namespace != SOAP_11 && namespace != SOAP_12) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        tree.element(root, localName = "Envelope", namespace = namespace)
        val children = tree.elements(root)
        if (children.size != 2) rejectSignature(SignatureRejection.STRUCTURE)
        val header = children.first()
        val body = children.last()
        tree.element(header, localName = "Header", namespace = namespace)
        tree.element(body, localName = "Body", namespace = namespace)
        val recipient = effectiveTarget(namespace, expectedTarget)
        return SoapMessageLocation(
            namespace = namespace,
            recipient = recipient,
            header = header,
            body = body,
            security = selectSecurity(header, namespace, recipient),
        )
    }

    private fun parts(
        location: SoapMessageLocation,
        securityChildren: List<XmlNodeKey>,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): UnsignedSoapParts {
        val timestamp = directTimestamp(securityChildren, requiresTimestamp)
        val headers =
            SoapRequiredHeaders(tree = tree, signedPart = ::signedPart)
                .select(
                    header = location.header,
                    soapNamespace = location.namespace,
                    target = location.recipient,
                    names = requiredHeaders,
                )
        return UnsignedSoapParts(
            security = location.security,
            body = signedPart(location.body),
            timestamp = timestamp,
            headers = headers,
        )
    }

    private fun selectSecurity(
        header: XmlNodeKey,
        namespace: String,
        recipient: String?,
    ): XmlNodeKey {
        if (recipient == NONE) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        val targets = HashSet<String?>()
        var selected: XmlNodeKey? = null
        for (headerChild in tree.elements(header)) {
            if (!nameIs(headerChild, namespace = WSSE, localName = "Security")) continue
            val target = soapRecipient(tree, headerChild, namespace)
            if (!targets.add(target)) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            if (target == recipient) selected = headerChild
        }
        return selected ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
    }

    private fun directTimestamp(
        children: List<XmlNodeKey>,
        required: Boolean,
    ): SoapPart? {
        val timestamps = children.filter { nameIs(it, namespace = WSU, localName = "Timestamp") }
        if (timestamps.size > 1 || required && timestamps.isEmpty()) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        return timestamps.singleOrNull()?.let(::signedPart)
    }

    private fun signedPart(node: XmlNodeKey): SoapPart {
        val id =
            attribute(node, namespace = WSU, localName = "Id")
                ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        tree.requireNcName(id, SignatureRejection.SIGNATURE_SELECTION)
        if (tree.snapshot.findId(id) != node) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        return SoapPart(node, id)
    }

    private fun nameIs(node: XmlNodeKey, namespace: String, localName: String): Boolean {
        tree.work.selectionVisit()
        val name = tree.snapshot.element(node).name
        return name.namespaceUri == namespace && name.localName == localName
    }

    private fun attribute(node: XmlNodeKey, namespace: String, localName: String): String? =
        tree.snapshot
            .element(node)
            .attributes
            .firstOrNull { attribute ->
                tree.work.selectionVisit()
                attribute.name.namespaceUri == namespace && attribute.name.localName == localName
            }
            ?.value
}

internal fun effectiveTarget(namespace: String, declared: String?): String? =
    if (namespace == SOAP_12) declared ?: ULTIMATE_RECEIVER else declared

internal fun soapRecipient(tree: SignatureTree, node: XmlNodeKey, namespace: String): String? {
    val attributeName = if (namespace == SOAP_12) "role" else "actor"
    val declared =
        tree.snapshot
            .element(node)
            .attributes
            .firstOrNull { attribute ->
                tree.work.selectionVisit()
                attribute.name.namespaceUri == namespace &&
                    attribute.name.localName == attributeName
            }
            ?.value
    if (declared != null && declared.isBlank()) rejectSignature(SignatureRejection.STRUCTURE)
    return effectiveTarget(namespace, declared)
}
