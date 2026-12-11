package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val MAXIMUM_TIMESTAMP_PROPERTIES: Int = 8

internal class SignatureTimestampMaterial(
    val method: SignatureCanonicalization,
    private val input: ByteArray,
    private val tokens: List<ByteArray>,
    val validationData: TimestampValidationDataMaterial?,
) {
    fun copyCanonicalInput(): ByteArray = input.copyOf()

    fun copyTokens(): List<ByteArray> = snapshotList(tokens.map { it.copyOf() })
}

internal data class SignatureXadesMaterial(
    val timestamps: List<SignatureTimestampMaterial>,
    val signatureValidationData: List<TimestampValidationDataMaterial>,
    val directValidationData: TimestampValidationDataMaterial? = null,
)

/**
 * Discovers timestamps and selected evidence from the verified signature's direct XAdES properties.
 */
internal class SignatureTimestampParser(
    private val tree: SignatureTree,
    capturesValidationData: Boolean,
    private val isSignatureDataEnabled: Boolean,
    private val isDirectValuesEnabled: Boolean,
) {
    private val validation =
        if (capturesValidationData || isSignatureDataEnabled || isDirectValuesEnabled) {
            TimestampValidationDataParser(tree)
        } else {
            null
        }

    fun read(
        verified: SignatureEngineResult,
        canonicalize: (SignatureCanonicalization) -> ByteArray,
    ): SignatureXadesMaterial {
        val signature = verified.shape.signature
        val properties =
            directProperties(signature) ?: return SignatureXadesMaterial(emptyList(), emptyList())
        val (stamps, signatureData, directValues) = locateEvidence(signature, properties, verified)
        if (stamps.size > MAXIMUM_TIMESTAMP_PROPERTIES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        var remainingTokens = MAXIMUM_TOKENS
        val results = stamps.map { location ->
            val stamp = location.node
            tree.attributes(stamp, setOf("Id"))
            val parts = tree.elements(stamp)
            val methodNode = parts.firstOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
            val hasExplicitMethod = tree.isElement(methodNode, "CanonicalizationMethod")
            val method =
                if (hasExplicitMethod) {
                    SignatureCanonicalizationParser(tree).parse(methodNode)
                } else {
                    SignatureCanonicalization(uri = SignatureAlgorithms.C14N10)
                }
            val tokenNodes = if (hasExplicitMethod) parts.drop(1) else parts
            if (tokenNodes.isEmpty()) rejectSignature(SignatureRejection.STRUCTURE)
            if (tokenNodes.size > remainingTokens) rejectSignature(SignatureRejection.VALUE_LIMIT)
            remainingTokens -= tokenNodes.size
            val tokens = tokenNodes.map { readSignatureTimestampToken(tree, it) }
            SignatureTimestampMaterial(
                method = method,
                input = canonicalize(method),
                tokens = tokens,
                validationData = location.followingSibling?.let { validation?.read(it) },
            )
        }
        val candidates = signatureData.map { key ->
            checkNotNull(validation).readSignatureContainer(key)
        }
        val direct = directValues?.let { location ->
            checkNotNull(validation)
                .readDirectValues(
                    certificateValues = location.certificateValues,
                    revocationValues = location.revocationValues,
                )
        }
        return SignatureXadesMaterial(
            timestamps = snapshotList(results),
            signatureValidationData = snapshotList(candidates),
            directValidationData = direct,
        )
    }

    fun checkSigningCertificate(verified: SignatureEngineResult, certificateDer: ByteArray) {
        val signature = verified.shape.signature
        val properties =
            directProperties(signature) ?: rejectSignature(SignatureRejection.STRUCTURE)
        requireTarget(signature, properties)
        val signed = requireSignedProperties(tree.elements(properties), verified)
        SigningCertificateV2Binding(tree).check(signed, certificateDer)
    }

    private fun locateEvidence(
        signature: XmlNodeKey,
        properties: XmlNodeKey,
        verified: SignatureEngineResult,
    ): EvidenceLocations {
        requireTarget(signature, properties)
        val children = tree.elements(properties)
        val unsigned = uniqueChild(children, "UnsignedProperties")
        val unsignedSignature = unsigned?.let {
            uniqueChild(tree.elements(it), "UnsignedSignatureProperties")
        }
        val siblings = unsignedSignature?.let { tree.elements(it) }.orEmpty()
        val stamps = siblings.mapIndexedNotNull { index, key ->
            if (isXades(key, "SignatureTimeStamp")) {
                StampLocation(node = key, followingSibling = siblings.getOrNull(index + 1))
            } else {
                null
            }
        }
        val candidates =
            if (isSignatureDataEnabled) {
                siblings.filter(checkNotNull(validation)::isSignatureContainer)
            } else {
                emptyList()
            }
        if (candidates.size > MAXIMUM_CONTAINERS) rejectSignature(SignatureRejection.VALUE_LIMIT)
        val certificateValues =
            if (isDirectValuesEnabled) uniqueChild(siblings, "CertificateValues") else null
        val revocationValues =
            if (isDirectValuesEnabled) uniqueChild(siblings, "RevocationValues") else null
        val directValues =
            if (certificateValues != null || revocationValues != null) {
                DirectValuesLocation(certificateValues, revocationValues)
            } else {
                null
            }
        if (stamps.isNotEmpty() || candidates.isNotEmpty() || directValues != null) {
            requireSignedProperties(children, verified)
        }
        return EvidenceLocations(stamps, candidates, directValues)
    }

    private fun directProperties(signature: XmlNodeKey): XmlNodeKey? {
        var properties: XmlNodeKey? = null
        for (child in tree.elements(signature)) {
            if (!tree.isElement(child, "Object")) continue
            tree.visitChildren(child) { key ->
                if (isXades(key, "QualifyingPropertiesReference")) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
                }
                if (isXades(key, "QualifyingProperties")) {
                    if (properties != null) rejectSignature(SignatureRejection.STRUCTURE)
                    properties = key
                }
            }
        }
        return properties
    }

    private fun requireTarget(signature: XmlNodeKey, properties: XmlNodeKey): Unit {
        val signatureId = tree.attributes(signature, setOf("Id"))["Id"]
        val target = tree.attributes(properties, setOf("Id", "Target"))["Target"]
        if (
            signatureId == null ||
                target != "#$signatureId" ||
                tree.snapshot.findId(signatureId) != signature
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
    }

    private fun requireSignedProperties(
        children: List<XmlNodeKey>,
        verified: SignatureEngineResult,
    ): XmlNodeKey {
        val signed =
            uniqueChild(children, "SignedProperties")
                ?: rejectSignature(SignatureRejection.STRUCTURE)
        val id =
            tree.attributes(signed, setOf("Id"))["Id"]
                ?: rejectSignature(SignatureRejection.STRUCTURE)
        val typedReferences =
            verified.references.filter { it.reference.type == SIGNED_PROPERTIES_TYPE }
        val reference =
            typedReferences.singleOrNull() ?: rejectSignature(SignatureRejection.STRUCTURE)
        val hasNonCanonicalTransform =
            reference.reference.transforms.any { it.canonicalization == null }
        if (
            reference.state != SignatureCheckState.VALID ||
                reference.selection?.targetKey != signed ||
                reference.reference.uri != "#$id"
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        if (hasNonCanonicalTransform) rejectSignature(SignatureRejection.STRUCTURE)
        return signed
    }

    private fun uniqueChild(children: List<XmlNodeKey>, name: String): XmlNodeKey? {
        var found: XmlNodeKey? = null
        val frame = tree.work.frame
        for (child in children) {
            frame?.timestampCandidate()
            if (isXades(child, name)) {
                if (found != null) rejectSignature(SignatureRejection.STRUCTURE)
                found = child
            }
        }
        return found
    }

    private fun isXades(key: XmlNodeKey, name: String): Boolean {
        tree.work.selectionVisit()
        val node = tree.snapshot.record(key).node
        return node is XmlElement &&
            node.name.namespaceUri == NAMESPACE &&
            node.name.localName == name
    }

    private data class EvidenceLocations(
        val stamps: List<StampLocation>,
        val signatureData: List<XmlNodeKey>,
        val directValues: DirectValuesLocation?,
    )

    private data class DirectValuesLocation(
        val certificateValues: XmlNodeKey?,
        val revocationValues: XmlNodeKey?,
    )

    private data class StampLocation(
        val node: XmlNodeKey,
        val followingSibling: XmlNodeKey?,
    )

    private companion object {
        const val NAMESPACE: String = "http://uri.etsi.org/01903/v1.3.2#"
        const val SIGNED_PROPERTIES_TYPE: String = "http://uri.etsi.org/01903#SignedProperties"
        const val MAXIMUM_CONTAINERS: Int = 8
        const val MAXIMUM_TOKENS: Int = 8
    }
}

private const val TIMESTAMP_NAMESPACE = "http://uri.etsi.org/01903/v1.3.2#"
private const val DER_ENCODING: String = "http://uri.etsi.org/01903/v1.2.2#DER"
private const val MAXIMUM_TOKEN_BYTES: Int = 65_536
private const val MAXIMUM_TOKEN_CHARACTERS: Int = 131_072

internal fun readSignatureTimestampToken(tree: SignatureTree, token: XmlNodeKey): ByteArray {
    tree.work.selectionVisit()
    val node = tree.snapshot.record(token).node
    if (
        node !is XmlElement ||
            node.name.namespaceUri != TIMESTAMP_NAMESPACE ||
            node.name.localName != "EncapsulatedTimeStamp"
    ) {
        rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
    }
    val encoding = tree.attributes(token, setOf("Id", "Encoding"))["Encoding"]
    if (encoding != null && encoding != DER_ENCODING) {
        rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
    }
    val lexical = tree.text(token, MAXIMUM_TOKEN_CHARACTERS)
    val bytes =
        SignatureBase64.decode(
            lexical = lexical,
            maximumLexicalCharacters = MAXIMUM_TOKEN_CHARACTERS,
            maximumDecodedBytes = MAXIMUM_TOKEN_BYTES,
            checkpoint = tree.work.checkpoint,
        )
    if (bytes.isEmpty()) rejectSignature(SignatureRejection.MALFORMED_VALUE)
    return bytes
}
