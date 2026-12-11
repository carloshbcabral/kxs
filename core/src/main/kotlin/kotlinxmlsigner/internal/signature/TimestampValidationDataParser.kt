package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

/**
 * Reads unsigned status and certificate bytes from selected XAdES evidence containers. Reuse this
 * parser across one verification operation to share its material limits.
 */
internal class TimestampValidationDataParser(private val tree: SignatureTree) {
    private var remainingObjects: Int = MAXIMUM_OBJECTS
    private var remainingLexical: Int = MAXIMUM_TOTAL_LEXICAL
    private var remainingBytes: Int = MAXIMUM_TOTAL_BYTES

    fun read(followingSibling: XmlNodeKey): TimestampValidationDataMaterial? {
        tree.work.selectionVisit()
        val node = tree.snapshot.record(followingSibling).node
        if (
            node !is XmlElement ||
                node.name.namespaceUri != VALIDATION_NAMESPACE ||
                node.name.localName != "TimeStampValidationData"
        ) {
            return null
        }

        // EN 319 132-1 clause 5.5.1.2 uses adjacency here. URI is only a hint and cannot
        // redirect material to a different timestamp, even if the hint disagrees.
        return readContainer(followingSibling, allowed = setOf("Id", "URI"))
    }

    fun isSignatureContainer(key: XmlNodeKey): Boolean {
        tree.work.selectionVisit()
        val node = tree.snapshot.record(key).node
        return node is XmlElement &&
            node.name.namespaceUri == VALIDATION_NAMESPACE &&
            node.name.localName == "AnyValidationData"
    }

    fun readSignatureContainer(key: XmlNodeKey): TimestampValidationDataMaterial =
        readContainer(key, allowed = setOf("Id"))

    private fun readContainer(
        key: XmlNodeKey,
        allowed: Set<String>,
    ): TimestampValidationDataMaterial {
        tree.attributes(key, allowed)
        val sections = orderedSections(key, VALIDATION_SECTIONS)
        return readDirectValues(
            certificateValues = sections["CertificateValues"],
            revocationValues = sections["RevocationValues"],
        )
    }

    fun readDirectValues(
        certificateValues: XmlNodeKey?,
        revocationValues: XmlNodeKey?,
    ): TimestampValidationDataMaterial {
        val certificates = certificateValues?.let(::readCertificates).orEmpty()
        val revocations = revocationValues?.let(::readRevocationSections).orEmpty()
        return TimestampValidationDataMaterial(
            certificates = certificates,
            crls = readValues(revocations["CRLValues"], "EncapsulatedCRLValue"),
            ocspResponses = readValues(revocations["OCSPValues"], "EncapsulatedOCSPValue"),
        )
    }

    private fun readCertificates(section: XmlNodeKey): List<ByteArray> {
        tree.attributes(section, setOf("Id"))
        return boundedItems(section).map { key ->
            val name = tree.snapshot.element(key).name
            if (name.namespaceUri == XADES_NAMESPACE && name.localName == "OtherCertificate") {
                rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
            }
            readValue(key, "EncapsulatedX509Certificate", MAXIMUM_CERTIFICATE_BYTES)
        }
    }

    private fun readRevocationSections(section: XmlNodeKey): Map<String, XmlNodeKey> {
        tree.attributes(section, setOf("Id"))
        return orderedSections(section, REVOCATION_SECTIONS, unsupported = "OtherValues")
    }

    private fun orderedSections(
        root: XmlNodeKey,
        orderedNames: List<String>,
        unsupported: String? = null,
    ): Map<String, XmlNodeKey> {
        val sections = LinkedHashMap<String, XmlNodeKey>()
        var previous = -1
        for (key in tree.elements(root)) {
            val name = tree.snapshot.element(key).name
            if (name.namespaceUri != XADES_NAMESPACE) rejectSignature(SignatureRejection.STRUCTURE)
            if (name.localName == unsupported) {
                rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
            }
            val position = orderedNames.indexOf(name.localName)
            if (position <= previous) rejectSignature(SignatureRejection.STRUCTURE)
            sections[name.localName] = key
            previous = position
        }
        return sections
    }

    private fun readValues(section: XmlNodeKey?, itemName: String): List<ByteArray> {
        if (section == null) return emptyList()
        tree.attributes(section, emptySet())
        val items = boundedItems(section)
        if (items.isEmpty()) rejectSignature(SignatureRejection.STRUCTURE)
        return items.map { readValue(it, itemName, MAXIMUM_REVOCATION_BYTES) }
    }

    private fun boundedItems(section: XmlNodeKey): List<XmlNodeKey> =
        tree.boundedElements(section, remainingObjects)

    private fun readValue(key: XmlNodeKey, itemName: String, maximumBytes: Int): ByteArray {
        if (remainingObjects == 0) rejectSignature(SignatureRejection.VALUE_LIMIT)
        tree.element(key = key, localName = itemName, namespace = XADES_NAMESPACE)
        val encoding = tree.attributes(key, setOf("Id", "Encoding"))["Encoding"]
        if (encoding != null && encoding != DER_ENCODING) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }

        val maximumLexical = minOf(a = remainingLexical, b = maximumBytes * LEXICAL_BYTE_MULTIPLIER)
        val lexical = tree.text(key, maximumLexical)
        val bytes =
            SignatureBase64.decode(
                lexical = lexical,
                maximumLexicalCharacters = maximumLexical,
                maximumDecodedBytes = minOf(a = remainingBytes, b = maximumBytes),
                checkpoint = tree.work.checkpoint,
            )
        if (bytes.isEmpty()) rejectSignature(SignatureRejection.MALFORMED_VALUE)
        remainingObjects--
        remainingLexical -= lexical.length
        remainingBytes -= bytes.size
        return bytes
    }

    private companion object {
        const val VALIDATION_NAMESPACE: String = "http://uri.etsi.org/01903/v1.4.1#"
        const val XADES_NAMESPACE: String = "http://uri.etsi.org/01903/v1.3.2#"
        const val DER_ENCODING: String = "http://uri.etsi.org/01903/v1.2.2#DER"
        const val MAXIMUM_OBJECTS: Int = 32
        const val MAXIMUM_CERTIFICATE_BYTES: Int = 16_384
        const val MAXIMUM_REVOCATION_BYTES: Int = 131_072
        const val MAXIMUM_TOTAL_BYTES: Int = 524_288
        const val MAXIMUM_TOTAL_LEXICAL: Int = 1_048_576
        const val LEXICAL_BYTE_MULTIPLIER: Int = 2
        val VALIDATION_SECTIONS: List<String> = listOf("CertificateValues", "RevocationValues")
        val REVOCATION_SECTIONS: List<String> = listOf("CRLValues", "OCSPValues")
    }
}
