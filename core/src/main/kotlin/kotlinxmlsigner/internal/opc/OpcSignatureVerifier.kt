package kotlinxmlsigner.internal.opc

import java.security.PublicKey
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal enum class OpcSignatureRejection {
    PART,
    MEDIA_TYPE,
    XML_SIGNATURE,
    CANONICALIZATION,
    PACKAGE_OBJECT,
    UNCOVERED_MANIFEST,
}

internal class OpcSignatureException(
    val reason: OpcSignatureRejection,
    val isIntegrityMismatch: Boolean = false,
) : IllegalArgumentException("OPC signature rejected: " + reason.name)

/**
 * Authenticates one supplied signature part and binds its manifest to the same checked snapshot.
 */
internal object OpcSignatureVerifier {
    private const val SIGNATURE_MEDIA =
        "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"
    private const val PACKAGE_OBJECT_ID = "idPackageObject"
    private const val PACKAGE_REFERENCE = "#idPackageObject"
    private val xmlLimits = XmlLimits(maxDepth = 16)
    private val refLimits = XmlReferenceLimits()
    private val signatureLimits = SignatureOperationLimits()

    fun verify(
        snapshot: OpcPackageSnapshot,
        signaturePart: OpcPart,
        key: PublicKey,
        checkpoint: () -> Unit = {},
    ): OpcManifestDigestResult {
        checkpoint()
        if (
            signaturePart.kind != OpcPartKind.CONTENT ||
                snapshot.find(signaturePart.name) !== signaturePart
        ) {
            reject(OpcSignatureRejection.PART)
        }
        val metadata = OpcMetadata.inspect(snapshot, checkpoint)
        if (metadata.mediaType(signaturePart)?.let(::asciiPartKey) != SIGNATURE_MEDIA) {
            reject(OpcSignatureRejection.MEDIA_TYPE)
        }
        val manifest = authenticateManifest(signaturePart.copyContent(), key, checkpoint)
        return OpcManifestDigestVerifier.verifyElement(snapshot, manifest, checkpoint)
    }

    private fun authenticateManifest(
        xml: ByteArray,
        key: PublicKey,
        checkpoint: () -> Unit,
    ): XmlElement =
        try {
            val document = OpcMetadata.readDocument(xml, checkpoint, xmlLimits)
            val work = XmlSelectionWork(refLimits, checkpoint)
            val policy =
                XmlIdPolicy(
                    listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                    limits = refLimits,
                    checkpoint = checkpoint,
                )
            val snapshot =
                XmlSnapshot.fromDocument(
                    document = document,
                    idPolicy = policy,
                    limits = xmlLimits,
                    work = work,
                )
            val signature = snapshot.rootKey
            val tree = SignatureTree(snapshot, work)
            if (!tree.isElement(signature, "Signature")) reject(OpcSignatureRejection.XML_SIGNATURE)
            checkCanonicalization(tree, signature)
            val packageObject =
                tree.elements(signature).singleOrNull { child ->
                    tree.isElement(child, "Object") &&
                        tree.attributes(child, setOf("Id", "MimeType", "Encoding"))["Id"] ==
                            PACKAGE_OBJECT_ID
                } ?: reject(OpcSignatureRejection.PACKAGE_OBJECT)
            val verified =
                SignatureVerificationEngine(
                        tree = tree,
                        limits = signatureLimits,
                        xmlOutputLimit = xmlLimits.maxOutputBytes,
                        crypto = JcaSignatureCrypto(SignatureRsaPolicy(), checkpoint),
                    )
                    .verify(signature, key)
            if (verified.integrityState != SignatureCheckState.VALID) {
                throw OpcSignatureException(
                    reason = OpcSignatureRejection.XML_SIGNATURE,
                    isIntegrityMismatch = verified.integrityState == SignatureCheckState.INVALID,
                )
            }
            requireManifestCoverage(verified, packageObject)
            val content = tree.elements(packageObject)
            if (
                content.size != 2 ||
                    !tree.isElement(content[0], "Manifest") ||
                    !tree.isElement(content[1], "SignatureProperties")
            ) {
                reject(OpcSignatureRejection.PACKAGE_OBJECT)
            }
            snapshot.element(content[0])
        } catch (_: OpcMetadataException) {
            reject(OpcSignatureRejection.XML_SIGNATURE)
        } catch (_: XmlProcessingException) {
            reject(OpcSignatureRejection.XML_SIGNATURE)
        } catch (_: XmlReferenceException) {
            reject(OpcSignatureRejection.XML_SIGNATURE)
        } catch (_: SignatureOperationException) {
            reject(OpcSignatureRejection.XML_SIGNATURE)
        }

    private fun requireManifestCoverage(
        verified: SignatureEngineResult,
        packageObject: XmlNodeKey,
    ) {
        val witness =
            verified.references.singleOrNull { reference ->
                reference.reference.uri == PACKAGE_REFERENCE &&
                    reference.selection?.targetKey == packageObject
            } ?: reject(OpcSignatureRejection.UNCOVERED_MANIFEST)
        if (
            witness.state != SignatureCheckState.VALID ||
                witness.reference.transforms.any { !isOpcCanonicalizationAlgorithm(it.algorithm) }
        ) {
            reject(OpcSignatureRejection.UNCOVERED_MANIFEST)
        }
    }

    private fun checkCanonicalization(tree: SignatureTree, signature: XmlNodeKey) {
        val signedInfo =
            tree.elements(signature).firstOrNull() ?: reject(OpcSignatureRejection.XML_SIGNATURE)
        if (!tree.isElement(signedInfo, "SignedInfo")) reject(OpcSignatureRejection.XML_SIGNATURE)
        val children = tree.elements(signedInfo)
        val method = children.firstOrNull() ?: reject(OpcSignatureRejection.XML_SIGNATURE)
        if (
            !tree.isElement(method, "CanonicalizationMethod") ||
                !isOpcCanonicalization(tree, method)
        ) {
            reject(OpcSignatureRejection.CANONICALIZATION)
        }
        for (reference in children.drop(2)) {
            for (chain in tree.elements(reference).filter { tree.isElement(it, "Transforms") }) {
                if (tree.elements(chain).any { !isOpcCanonicalization(tree, it) }) {
                    reject(OpcSignatureRejection.CANONICALIZATION)
                }
            }
        }
    }

    private fun isOpcCanonicalization(tree: SignatureTree, tag: XmlNodeKey): Boolean =
        isOpcCanonicalizationAlgorithm(tree.attributes(tag, setOf("Algorithm"))["Algorithm"])

    private fun isOpcCanonicalizationAlgorithm(algorithm: String?): Boolean =
        when (algorithm) {
            SignatureAlgorithms.C14N10,
            SignatureAlgorithms.C14N10_COMMENTS -> true
            else -> false
        }

    private fun reject(reason: OpcSignatureRejection): Nothing = throw OpcSignatureException(reason)
}
