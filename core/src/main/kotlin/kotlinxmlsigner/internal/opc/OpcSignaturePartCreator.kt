package kotlinxmlsigner.internal.opc

import java.net.URI
import java.security.KeyPair
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.time.temporal.ChronoUnit
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.creation.CreationCanonicalBudget
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.creation.CreationJca
import kotlinxmlsigner.internal.creation.CreationSigningInput
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

private const val DS = SignatureAlgorithms.NAMESPACE
private const val OPC = "http://schemas.openxmlformats.org/package/2006/digital-signature"
private const val OBJECT_ID = "idPackageObject"
private const val SIGNATURE_ID = "idOpcSignature"
private const val FORMAT = "YYYY-MM-DDThh:mm:ssTZD"

internal data class OpcSigningRelationships(
    val part: OpcPart,
    val ids: List<String> = emptyList(),
    val types: List<String> = emptyList(),
)

// Keep provider key and certificate handles out of generated equality and diagnostic methods.
@Suppress("detekt.UseDataClass")
internal class OpcSignaturePartRequest(
    val parts: List<OpcPart>,
    val keyPair: KeyPair,
    val claimedTime: Instant,
    val relationships: List<OpcSigningRelationships> = emptyList(),
    val certificate: X509Certificate? = null,
)

/** Creates an OPC XML signature for selected content parts and package relationships. */
internal object OpcSignaturePartCreator {
    private const val REL_TRANSFORM =
        "http://schemas.openxmlformats.org/package/2006/RelationshipTransform"
    private val compactableTags =
        Regex(
            """<(DigestMethod|Transform|opc:RelationshipReference|opc:RelationshipsGroupReference)( [^<>]+)></\1>""",
        )
    private const val UTC_TIMESTAMP_LENGTH = 20
    private const val MAX_MANIFEST_REFERENCES = 512
    private const val MAX_RELATIONSHIP_SELECTORS = 512
    private const val MAX_TOTAL_RELATIONSHIP_SELECTORS = 4_096
    private val xmlLimits = XmlLimits(maxDepth = 16)
    private val operationLimits = SignatureOperationLimits()
    private val rsaPolicy = SignatureRsaPolicy()

    fun create(
        snapshot: OpcPackageSnapshot,
        request: OpcSignaturePartRequest,
        checkpoint: () -> Unit = {},
    ): ByteArray {
        checkpoint()
        validateManifestSize(request, checkpoint)
        val claimed = request.claimedTime.truncatedTo(ChronoUnit.SECONDS).toString()
        require(claimed.length == UTC_TIMESTAMP_LENGTH && claimed[0].isDigit())
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val ids =
            XmlIdPolicy(
                listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                limits = work.limits,
                checkpoint = checkpoint,
            )
        val documents =
            CreationDocumentSupport(
                xmlLimits = xmlLimits,
                operationLimits = operationLimits,
                idPolicy = ids,
                work = work,
            )
        val platform = JcaSignatureCrypto(rsaPolicy, checkpoint)
        val manifest =
            manifest(
                snapshot = snapshot,
                parts = request.parts,
                relationships = request.relationships,
                crypto = platform,
                checkpoint = checkpoint,
            )
        val packageObject = packageObject(manifest, claimed)
        val keyInfo =
            request.certificate?.let { certificateKeyInfo(it, request.keyPair.public, checkpoint) }
        val signature = OpcSignatureDocument(packageObject, keyInfo)
        return finishSigning(
            signature = signature,
            keyPair = request.keyPair,
            documents = documents,
            work = work,
            platform = platform,
        )
    }

    private fun validateManifestSize(request: OpcSignaturePartRequest, checkpoint: () -> Unit) {
        require(
            request.parts.size.toLong() + request.relationships.size in
                1L..MAX_MANIFEST_REFERENCES.toLong(),
        )
        require(
            request.relationships.sumOf { selection ->
                checkpoint()
                selection.ids.size.toLong() + selection.types.size.toLong()
            } <= MAX_TOTAL_RELATIONSHIP_SELECTORS,
        ) {
            "The combined OPC relationship selector limit was exceeded."
        }
    }

    private fun finishSigning(
        signature: OpcSignatureDocument,
        keyPair: KeyPair,
        documents: CreationDocumentSupport,
        work: XmlSelectionWork,
        platform: JcaSignatureCrypto,
    ): ByteArray {
        val checkpoint = work.checkpoint
        val signer =
            CreationJca(
                policy = rsaPolicy,
                method = SignatureMethod.RSA_SHA256,
                maximumSignatureBytes = operationLimits.maxSignatureBytes,
                maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
                checkpoint = checkpoint,
            )
        val placeholder = ByteArray(signer.signatureWidth(keyPair.public))
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val method = checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.C14N10))
        val template =
            documents.snapshot(
                signature.document(
                    digest = ByteArray(SignatureAlgorithms.SHA256_BYTES),
                    value = placeholder,
                ),
            )
        val canonicalObject =
            canonicalObject(
                template = template,
                canonical = canonical,
                method = method,
                work = work,
            )
        val budget =
            CreationCanonicalBudget(operationLimits.maxCanonicalBytes, platform, checkpoint)
        val digest = budget.digest(canonicalObject)
        val unsigned = documents.snapshot(signature.document(digest = digest, value = placeholder))
        val expanded =
            documents.complete(
                input =
                    CreationSigningInput(
                        unsigned = unsigned,
                        canonical = canonical,
                        method = method,
                        referenceBytes = canonicalObject.size.toLong(),
                        crypto = budget,
                    ),
                publicKey = keyPair.public,
                sign = { signer.sign(keyPair.private, keyPair.public, it) },
                finalDocument = { value -> signature.document(digest = digest, value = value) },
            )
        val serialized = compactEmptyOpcTags(expanded)
        documents.verifyFinal(serialized, keyPair.public, budget)
        checkpoint()
        return serialized.encodeToByteArray()
    }

    private fun canonicalObject(
        template: XmlSnapshot,
        canonical: SignatureCanonicalWork,
        method: SignatureCanonicalization,
        work: XmlSelectionWork,
    ): ByteArray {
        val selected =
            XmlReferenceSelection.resolve(
                snapshot = template,
                present = true,
                value = "#$OBJECT_ID",
                work = work,
            )
        return canonical.write(selected, method, isSignedInfo = false)
    }

    // WindowsBase expects these generated empty tags in self-closing form.
    // Canonicalization still expands them for digest and signature operations.
    private fun compactEmptyOpcTags(xml: String): String =
        compactableTags.replace(xml) { match ->
            "<" + match.groupValues[1] + match.groupValues[2] + "/>"
        }

    private fun manifest(
        snapshot: OpcPackageSnapshot,
        parts: List<OpcPart>,
        relationships: List<OpcSigningRelationships>,
        crypto: JcaSignatureCrypto,
        checkpoint: () -> Unit,
    ): XmlElement {
        val metadata = OpcMetadata.inspect(snapshot, checkpoint)
        val seen = HashSet<OpcPart>()
        val references = parts.map { part ->
            checkpoint()
            require(
                part.kind == OpcPartKind.CONTENT &&
                    snapshot.find(part.name) === part &&
                    seen.add(part),
            )
            val media = requireNotNull(metadata.mediaType(part))
            val query = URI(null, null, null, "ContentType=$media", null).rawQuery
            reference(part.name + "?" + query, crypto.digest(part.copyContent()))
        }
        val relationshipReferences = relationships.map { selection ->
            checkpoint()
            val part = selection.part
            require(
                part.kind == OpcPartKind.RELATIONSHIPS &&
                    snapshot.find(part.name) === part &&
                    seen.add(part),
            )
            val transform = relationshipTransform(snapshot, selection, checkpoint)
            val bytes =
                OpcRelationshipTransform.canonicalBytes(
                    snapshot = snapshot,
                    part = part,
                    selectorsElement = transform,
                    options = OpcRelationshipCanonicalization(isCommentsIncluded = false),
                    checkpoint = checkpoint,
                )
            reference(
                part.name + "?ContentType=" + OPC_RELATIONSHIPS_MEDIA_TYPE,
                crypto.digest(bytes),
                transforms =
                    listOf(
                        transform,
                        algorithm(name = "Transform", uri = SignatureAlgorithms.C14N10),
                    ),
            )
        }
        return dsElement("Manifest", children = references + relationshipReferences)
    }

    private fun relationshipTransform(
        snapshot: OpcPackageSnapshot,
        selection: OpcSigningRelationships,
        checkpoint: () -> Unit,
    ): XmlElement {
        require(
            selection.ids.size.toLong() + selection.types.size in
                1L..MAX_RELATIONSHIP_SELECTORS.toLong(),
        )
        val document = OpcMetadata.readDocument(selection.part.copyContent(), checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().single()
        val relationships =
            OpcRelationships.resolve(
                root = root,
                relationPart = selection.part,
                snapshot = snapshot,
                checkpoint = checkpoint,
            )
        val selectors =
            selectorNodes(
                requested = selection.ids,
                available = relationships.map(OpcRelationship::id),
                element = "RelationshipReference",
                attribute = "SourceId",
                checkpoint = checkpoint,
            ) +
                selectorNodes(
                    requested = selection.types,
                    available = relationships.map(OpcRelationship::type),
                    element = "RelationshipsGroupReference",
                    attribute = "SourceType",
                    checkpoint = checkpoint,
                )
        return dsElement(
                "Transform",
                attributes = listOf(attr(name = "Algorithm", value = REL_TRANSFORM)),
                children = selectors,
            )
            .copy(namespaces = listOf(XmlNamespace(prefix = "opc", uri = OPC)))
    }

    private fun selectorNodes(
        requested: List<String>,
        available: List<String>,
        element: String,
        attribute: String,
        checkpoint: () -> Unit,
    ): List<XmlElement> {
        val admitted = available.mapTo(HashSet(), ::asciiPartKey)
        val seen = HashSet<String>()
        return requested.map { value ->
            checkpoint()
            val folded = asciiPartKey(value)
            require(folded in admitted && seen.add(folded))
            opcElement(element, attributes = listOf(attr(name = attribute, value = value)))
        }
    }

    private fun certificateKeyInfo(
        certificate: X509Certificate,
        signingKey: PublicKey,
        checkpoint: () -> Unit,
    ): XmlElement {
        checkpoint()
        val der = certificate.encoded
        require(der.size in 1..OpcEmbeddedCertificate.MAX_BYTES) {
            "Certificate encoding exceeds the OPC limit."
        }
        val parsed =
            der.inputStream().use { input ->
                val decoded = CertificateFactory.getInstance("X.509").generateCertificate(input)
                require(
                    decoded is X509Certificate &&
                        input.available() == 0 &&
                        decoded.encoded.contentEquals(der),
                )
                decoded
            }
        val certifiedKey = parsed.publicKey
        require(
            signingKey is RSAPublicKey &&
                certifiedKey is RSAPublicKey &&
                signingKey.modulus == certifiedKey.modulus &&
                signingKey.publicExponent == certifiedKey.publicExponent,
        ) {
            "Certificate public key does not match the signing key."
        }
        checkpoint()
        return dsElement(
            "KeyInfo",
            children =
                listOf(dsElement("X509Data", children = listOf(base64("X509Certificate", der)))),
        )
    }
}

private class OpcSignatureDocument(
    private val packageObject: XmlElement,
    private val keyInfo: XmlElement?,
) {
    fun document(digest: ByteArray, value: ByteArray): XmlDocument {
        val signedInfo =
            dsElement(
                "SignedInfo",
                children =
                    listOf(
                        algorithm(
                            name = "CanonicalizationMethod",
                            uri = SignatureAlgorithms.C14N10,
                        ),
                        algorithm(name = "SignatureMethod", uri = SignatureAlgorithms.RSA_SHA256),
                        reference("#$OBJECT_ID", digest, type = DS + "Object"),
                    ),
            )
        val root =
            dsElement(
                    "Signature",
                    attributes = listOf(attr(name = "Id", value = SIGNATURE_ID)),
                    children =
                        listOf(signedInfo, base64("SignatureValue", value)) +
                            listOfNotNull(keyInfo) +
                            packageObject,
                )
                .copy(namespaces = listOf(XmlNamespace(prefix = "", uri = DS)))
        return XmlDocument(listOf(root))
    }
}

private fun packageObject(manifest: XmlElement, claimedTime: String): XmlElement {
    val signatureTime =
        opcElement(
                "SignatureTime",
                children =
                    listOf(
                        opcElement("Format", children = listOf(XmlText(FORMAT))),
                        opcElement("Value", children = listOf(XmlText(claimedTime))),
                    ),
            )
            .copy(namespaces = listOf(XmlNamespace(prefix = "opc", uri = OPC)))
    val property =
        dsElement(
            "SignatureProperty",
            attributes =
                listOf(
                    attr(name = "Id", value = "idSignatureTime"),
                    attr(name = "Target", value = "#$SIGNATURE_ID"),
                ),
            children = listOf(signatureTime),
        )
    return dsElement(
        "Object",
        attributes = listOf(attr(name = "Id", value = OBJECT_ID)),
        children = listOf(manifest, dsElement("SignatureProperties", children = listOf(property))),
    )
}

private fun reference(
    uri: String,
    digest: ByteArray,
    type: String? = null,
    transforms: List<XmlElement> = emptyList(),
): XmlElement {
    val attributes = listOf(attr(name = "URI", value = uri))
    val transformChildren =
        if (transforms.isEmpty()) {
            emptyList()
        } else {
            listOf(dsElement("Transforms", children = transforms))
        }
    return dsElement(
        "Reference",
        attributes =
            if (type == null) attributes else attributes + attr(name = "Type", value = type),
        children =
            transformChildren +
                listOf(
                    algorithm(name = "DigestMethod", uri = SignatureAlgorithms.SHA256),
                    base64("DigestValue", digest),
                ),
    )
}

private fun base64(name: String, value: ByteArray): XmlElement =
    dsElement(name, children = listOf(XmlText(Base64.encode(value))))

private fun algorithm(name: String, uri: String): XmlElement =
    dsElement(name, attributes = listOf(attr(name = "Algorithm", value = uri)))

private fun attr(name: String, value: String): XmlAttribute =
    XmlAttribute(XmlName(namespaceUri = "", localName = name, prefix = ""), value)

private fun dsElement(
    name: String,
    attributes: List<XmlAttribute> = emptyList(),
    children: List<XmlNode> = emptyList(),
): XmlElement =
    XmlElement(
        name = XmlName(namespaceUri = DS, localName = name, prefix = ""),
        namespaces = emptyList(),
        attributes = attributes,
        children = children,
    )

private fun opcElement(
    name: String,
    attributes: List<XmlAttribute> = emptyList(),
    children: List<XmlNode> = emptyList(),
): XmlElement =
    XmlElement(
        name = XmlName(namespaceUri = OPC, localName = name, prefix = "opc"),
        namespaces = emptyList(),
        attributes = attributes,
        children = children,
    )
