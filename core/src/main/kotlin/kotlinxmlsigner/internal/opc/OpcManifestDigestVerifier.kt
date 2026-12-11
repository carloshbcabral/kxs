package kotlinxmlsigner.internal.opc

import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlOctetInput
import kotlinxmlsigner.internal.xml.XmlText

internal enum class OpcManifestRejection {
    SHAPE,
    INVALID_REFERENCE,
    MISSING_PART,
    CONTENT_TYPE_MISMATCH,
    DUPLICATE_PART,
    UNSUPPORTED_TRANSFORM,
    UNSUPPORTED_DIGEST,
    INVALID_DIGEST,
    DIGEST_MISMATCH,
    CANONICAL_OUTPUT_LIMIT,
}

internal class OpcManifestException(val reason: OpcManifestRejection) :
    IllegalArgumentException("OPC manifest rejected: " + reason.name)

internal enum class OpcReferenceScope {
    WHOLE_PART,
    CANONICAL_XML,
    RELATIONSHIP_SELECTION,
}

internal data class OpcCheckedReference(val partName: String, val scope: OpcReferenceScope)

internal class OpcManifestDigestResult(
    private val checked: List<OpcCheckedReference>,
    private val unreferenced: List<String>,
) {
    fun checkedReferences(): List<OpcCheckedReference> = checked.toList()

    fun unreferencedParts(): List<String> = unreferenced.toList()
}

/** Verifies digest values in one manifest, independently of the outer signature and trust. */
internal object OpcManifestDigestVerifier {
    private const val MEDIA_QUERY = "ContentType="
    private const val ALGORITHM_ATTRIBUTE = "Algorithm"
    private const val MAX_DIGEST_LEXICAL_CHARACTERS = 512
    private const val SHA256_DIGEST_BYTES = 32
    private const val SHA384_DIGEST_BYTES = 48
    private const val SHA512_DIGEST_BYTES = 64
    private const val RELATIONSHIPS_TRANSFORM =
        "http://schemas.openxmlformats.org/package/2006/RelationshipTransform"
    private val rawXmlLimits = XmlLimits()
    private val manifestLimits =
        XmlLimits(
            maxInputBytes = 262_144,
            maxDepth = 5,
            maxNodes = 16_384,
            maxAttributesPerElement = 8,
            maxNamespacesPerElement = 16,
            maxTextCharacters = 262_144,
        )

    fun verify(
        snapshot: OpcPackageSnapshot,
        manifestXml: ByteArray,
        checkpoint: () -> Unit = {},
    ): OpcManifestDigestResult {
        checkpoint()
        val document = OpcMetadata.readDocument(manifestXml, checkpoint, manifestLimits)
        val root =
            document.children.filterIsInstance<XmlElement>().singleOrNull()
                ?: reject(OpcManifestRejection.SHAPE)
        return verifyElement(snapshot, root, checkpoint)
    }

    fun verifyElement(
        snapshot: OpcPackageSnapshot,
        root: XmlElement,
        checkpoint: () -> Unit,
    ): OpcManifestDigestResult {
        if (!root.isDsig("Manifest") || opcAttributes(root).keys.any { it != "Id" }) {
            reject(OpcManifestRejection.SHAPE)
        }
        val entries = opcChildren(root)
        if (entries.isEmpty()) reject(OpcManifestRejection.SHAPE)
        val metadata = OpcMetadata.inspect(snapshot, checkpoint)
        val referenced = HashSet<String>()
        val checked = entries.map { reference ->
            checkpoint()
            val parsed =
                parse(
                    reference = reference,
                    snapshot = snapshot,
                    metadata = metadata,
                    checkpoint = checkpoint,
                )
            if (!referenced.add(parsed.part.name)) reject(OpcManifestRejection.DUPLICATE_PART)
            val bytes = digestInput(parsed, snapshot, checkpoint)
            val actual = MessageDigest.getInstance(parsed.algorithm.jcaName).digest(bytes)
            checkpoint()
            if (!MessageDigest.isEqual(actual, parsed.expected)) {
                reject(OpcManifestRejection.DIGEST_MISMATCH)
            }
            OpcCheckedReference(parsed.part.name, parsed.scope)
        }
        val unreferenced =
            snapshot.parts().mapNotNull { part ->
                checkpoint()
                part.name.takeUnless(referenced::contains)
            }
        return OpcManifestDigestResult(checked, unreferenced)
    }

    private fun parse(
        reference: XmlElement,
        snapshot: OpcPackageSnapshot,
        metadata: OpcPackageMetadata,
        checkpoint: () -> Unit,
    ): ParsedReference {
        if (!reference.isDsig("Reference")) reject(OpcManifestRejection.SHAPE)
        val attributes = opcAttributes(reference)
        if (attributes.keys.any { it != "URI" && it != "Id" && it != "Type" }) {
            reject(OpcManifestRejection.SHAPE)
        }
        val part =
            resolve(
                attributes["URI"] ?: reject(OpcManifestRejection.INVALID_REFERENCE),
                snapshot,
                metadata,
            )
        val children = opcChildren(reference)
        val transforms = children.firstOrNull()?.takeIf { it.isDsig("Transforms") }
        val digestFields = if (transforms == null) children else children.drop(1)
        if (
            digestFields.size != 2 ||
                !digestFields[0].isDsig("DigestMethod") ||
                !digestFields[1].isDsig("DigestValue")
        ) {
            reject(OpcManifestRejection.SHAPE)
        }
        val algorithm = digestAlgorithm(digestFields[0])
        val expected = decodeDigest(digestFields[1], algorithm.bytes, checkpoint)
        val chain = parseChain(transforms, part)
        return ParsedReference(
            part = part,
            algorithm = algorithm,
            expected = expected,
            chain = chain,
        )
    }

    private fun digestAlgorithm(method: XmlElement): DigestAlgorithm {
        val methodAttrs = opcAttributes(method)
        if (methodAttrs.size != 1 || opcChildren(method).isNotEmpty()) {
            reject(OpcManifestRejection.SHAPE)
        }
        return when (methodAttrs[ALGORITHM_ATTRIBUTE]) {
            SignatureAlgorithms.SHA256 -> DigestAlgorithm("SHA-256", SHA256_DIGEST_BYTES)
            "http://www.w3.org/2001/04/xmldsig-more#sha384" ->
                DigestAlgorithm("SHA-384", SHA384_DIGEST_BYTES)
            "http://www.w3.org/2001/04/xmlenc#sha512" ->
                DigestAlgorithm("SHA-512", SHA512_DIGEST_BYTES)
            else -> reject(OpcManifestRejection.UNSUPPORTED_DIGEST)
        }
    }

    private fun resolve(
        lexical: String,
        snapshot: OpcPackageSnapshot,
        metadata: OpcPackageMetadata,
    ): OpcPart {
        val uri =
            try {
                URI(lexical)
            } catch (_: URISyntaxException) {
                reject(OpcManifestRejection.INVALID_REFERENCE)
            }
        val rawQuery = uri.rawQuery ?: reject(OpcManifestRejection.INVALID_REFERENCE)
        if (!lexical.startsWith('/') || lexical.startsWith("//") || uri.isAbsolute) {
            reject(OpcManifestRejection.INVALID_REFERENCE)
        }
        if (
            uri.rawAuthority != null || uri.rawFragment != null || !rawQuery.startsWith(MEDIA_QUERY)
        ) {
            reject(OpcManifestRejection.INVALID_REFERENCE)
        }
        val part =
            try {
                snapshot.find(uri.rawPath)
            } catch (_: OpcPackageException) {
                reject(OpcManifestRejection.INVALID_REFERENCE)
            } ?: reject(OpcManifestRejection.MISSING_PART)
        val value = uri.query.removePrefix(MEDIA_QUERY)
        val actual = metadata.mediaType(part) ?: reject(OpcManifestRejection.CONTENT_TYPE_MISMATCH)
        if (asciiPartKey(value) != asciiPartKey(actual)) {
            reject(OpcManifestRejection.CONTENT_TYPE_MISMATCH)
        }
        return part
    }

    private fun decodeDigest(element: XmlElement, width: Int, checkpoint: () -> Unit): ByteArray {
        if (opcAttributes(element).isNotEmpty()) reject(OpcManifestRejection.SHAPE)
        val text = buildString {
            for (child in element.children) {
                checkpoint()
                when (child) {
                    is XmlText -> append(child.value)
                    is XmlComment,
                    is XmlInstruction -> Unit
                    is XmlElement -> reject(OpcManifestRejection.SHAPE)
                }
            }
        }
        return try {
            SignatureBase64.decode(
                    lexical = text,
                    maximumLexicalCharacters = MAX_DIGEST_LEXICAL_CHARACTERS,
                    maximumDecodedBytes = width,
                    checkpoint = checkpoint,
                )
                .also { if (it.size != width) reject(OpcManifestRejection.INVALID_DIGEST) }
        } catch (_: SignatureOperationException) {
            reject(OpcManifestRejection.INVALID_DIGEST)
        }
    }

    private fun parseChain(element: XmlElement?, part: OpcPart): Chain {
        if (element == null) return Chain(null, null)
        if (opcAttributes(element).isNotEmpty()) reject(OpcManifestRejection.SHAPE)
        val entries = opcChildren(element)
        if (entries.any { !it.isDsig("Transform") }) reject(OpcManifestRejection.SHAPE)
        if (entries.size !in 1..2) reject(OpcManifestRejection.UNSUPPORTED_TRANSFORM)
        val canonical = entries.last()
        val attrs = opcAttributes(canonical)
        if (attrs.size != 1 || opcChildren(canonical).isNotEmpty()) {
            reject(OpcManifestRejection.UNSUPPORTED_TRANSFORM)
        }
        val isCommentsIncluded =
            when (attrs[ALGORITHM_ATTRIBUTE]) {
                SignatureAlgorithms.C14N10 -> false
                SignatureAlgorithms.C14N10_COMMENTS -> true
                else -> reject(OpcManifestRejection.UNSUPPORTED_TRANSFORM)
            }
        val relationships = entries.firstOrNull()?.takeIf { entries.size == 2 }
        if (
            relationships != null &&
                (part.kind != OpcPartKind.RELATIONSHIPS ||
                    opcAttributes(relationships) !=
                        mapOf(ALGORITHM_ATTRIBUTE to RELATIONSHIPS_TRANSFORM))
        ) {
            reject(OpcManifestRejection.UNSUPPORTED_TRANSFORM)
        }
        return Chain(isCommentsIncluded, relationships)
    }

    private fun digestInput(
        reference: ParsedReference,
        snapshot: OpcPackageSnapshot,
        checkpoint: () -> Unit,
    ): ByteArray {
        val isCommentsIncluded =
            reference.chain.isCommentsIncluded ?: return reference.part.copyContent()
        val relationships = reference.chain.relationships
        return if (relationships == null) {
            canonicalPart(reference.part, isCommentsIncluded, checkpoint)
        } else {
            OpcRelationshipTransform.canonicalBytes(
                snapshot = snapshot,
                part = reference.part,
                selectorsElement = relationships,
                options =
                    OpcRelationshipCanonicalization(
                        isCommentsIncluded,
                        rawXmlLimits.maxOutputBytes,
                    ),
                checkpoint = checkpoint,
            )
        }
    }

    private fun canonicalPart(
        part: OpcPart,
        isCommentsIncluded: Boolean,
        checkpoint: () -> Unit,
    ): ByteArray {
        val raw = part.copyContent()
        if (raw.size > rawXmlLimits.maxInputBytes) {
            throw OpcMetadataException(OpcMetadataRejection.XML, XmlRejection.INPUT_LIMIT)
        }
        val document =
            try {
                XmlOctetInput.read(raw, rawXmlLimits, checkpoint)
            } catch (failure: XmlProcessingException) {
                throw OpcMetadataException(
                    reason = OpcMetadataRejection.XML,
                    xmlReason = failure.reason,
                    cause = failure,
                )
            }
        return try {
            CanonicalDocumentWriter.write(
                document = document,
                includeComments = isCommentsIncluded,
                maxOutputBytes = rawXmlLimits.maxOutputBytes,
                checkpoint = checkpoint,
            )
        } catch (_: CanonicalOutputLimitExceeded) {
            reject(OpcManifestRejection.CANONICAL_OUTPUT_LIMIT)
        }
    }

    private fun XmlElement.isDsig(local: String): Boolean =
        name.localName == local && name.namespaceUri == SignatureAlgorithms.NAMESPACE

    private fun reject(reason: OpcManifestRejection): Nothing = throw OpcManifestException(reason)

    private data class DigestAlgorithm(val jcaName: String, val bytes: Int)

    private data class Chain(val isCommentsIncluded: Boolean?, val relationships: XmlElement?)

    private class ParsedReference(
        val part: OpcPart,
        val algorithm: DigestAlgorithm,
        val expected: ByteArray,
        val chain: Chain,
    ) {
        val scope: OpcReferenceScope
            get() =
                when {
                    chain.relationships != null -> OpcReferenceScope.RELATIONSHIP_SELECTION
                    chain.isCommentsIncluded != null -> OpcReferenceScope.CANONICAL_XML
                    else -> OpcReferenceScope.WHOLE_PART
                }
    }
}
