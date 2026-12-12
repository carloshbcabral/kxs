package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.internal.creation.CreationCanonicalBudget
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val SIGNATURE_CHILDREN = 4
private const val KEY_INFO_INDEX = 2
private const val OBJECT_INDEX = 3

/** Issues copying receipts from the same snapshot used by the final verifier. */
internal class XadesCreationReadback(
    private val documents: CreationDocumentSupport,
    private val limits: SignatureVerificationOptions,
    private val work: XmlSelectionWork,
) {
    fun read(
        serialized: String,
        result: SignatureEngineResult,
        snapshot: XmlSnapshot,
        signatureTree: XadesSignatureTree,
        crypto: CreationCanonicalBudget<*>,
    ): XmlXadesSignatureCreation.Created {
        val references = signatureTree.references
        val tree = SignatureTree(snapshot, work)
        val properties = readProperties(tree, result, signatureTree)
        val payload =
            SignatureLocationLookup(snapshot, work).find(references.payload.location)
                ?: rejectBinding()
        val selections =
            referenceSelections(
                tree = tree,
                result = result,
                references = references,
                payload = payload,
                properties = properties,
            )
        val canonical =
            SignatureCanonicalWork(
                limits.signature.copy(maxCanonicalBytes = crypto.remainingBytes),
                limits.xml.maxOutputBytes,
                work,
            )
        val payloadBytes = replay(selections.first, canonical, crypto)
        val propertiesBytes = replay(selections.second, canonical, crypto)
        val signedInfo = documents.canonicalSignedInfo(snapshot, canonical, XADES_CANONICALIZATION)
        crypto.charge(signedInfo)
        return XmlXadesSignatureCreation.Created(
            xml = serialized,
            payloadBytes = payloadBytes,
            signedPropertiesBytes = propertiesBytes,
            signedInfoBytes = signedInfo,
        )
    }

    private fun readProperties(
        tree: SignatureTree,
        result: SignatureEngineResult,
        signatureTree: XadesSignatureTree,
    ): XmlNodeKey {
        val signature = result.shape.signature
        val ids = signatureTree.references
        if (
            tree.attributes(signature, setOf("Id"))["Id"] != ids.signature ||
                result.shape.canonicalization != XADES_CANONICALIZATION ||
                result.shape.method != signatureTree.method
        ) {
            rejectBinding()
        }
        val children = tree.elements(signature)
        if (children.size != SIGNATURE_CHILDREN) rejectBinding()
        requireCertificate(tree, children[KEY_INFO_INDEX], signatureTree.certificateValue)
        val objectNode = children[OBJECT_INDEX]
        tree.element(objectNode, "Object")
        val qualifying = singleChild(tree, objectNode)
        tree.element(
            key = qualifying,
            localName = "QualifyingProperties",
            namespace = XADES_NAMESPACE,
        )
        if (tree.attributes(qualifying, setOf("Target"))["Target"] != "#${ids.signature}") {
            rejectBinding()
        }
        val properties = singleChild(tree, qualifying)
        tree.element(key = properties, localName = "SignedProperties", namespace = XADES_NAMESPACE)
        if (tree.attributes(properties, setOf("Id"))["Id"] != ids.signedProperties) rejectBinding()
        return properties
    }

    private fun requireCertificate(tree: SignatureTree, keyInfo: XmlNodeKey, expected: String) {
        tree.element(keyInfo, "KeyInfo")
        val data = singleChild(tree, keyInfo)
        tree.element(data, "X509Data")
        val certificate = singleChild(tree, data)
        tree.element(certificate, "X509Certificate")
        if (tree.text(certificate, expected.length) != expected) rejectBinding()
    }

    private fun referenceSelections(
        tree: SignatureTree,
        result: SignatureEngineResult,
        references: XadesReferences,
        payload: XmlNodeKey,
        properties: XmlNodeKey,
    ): Pair<XmlNodeSelection, XmlNodeSelection> {
        val signature = result.shape.signature
        if (tree.snapshot.containsInSubtree(root = signature, atom = payload, work = work)) {
            rejectBinding()
        }
        val dataReference = result.references[0]
        val propertiesReference = result.references[1]
        if (
            dataReference.reference.uri != references.payload.referenceUri ||
                dataReference.reference.type != null
        ) {
            rejectBinding()
        }
        if (
            propertiesReference.reference.uri != "#${references.signedProperties}" ||
                propertiesReference.reference.type != XADES_SIGNED_PROPERTIES_TYPE
        ) {
            rejectBinding()
        }
        return requireReference(
            tree = tree,
            reference = dataReference,
            id = references.dataReference,
            target = payload,
        ) to
            requireReference(
                tree = tree,
                reference = propertiesReference,
                id = references.propertiesReference,
                target = properties,
            )
    }

    private fun requireReference(
        tree: SignatureTree,
        reference: SignatureReferenceCheck,
        id: String,
        target: XmlNodeKey,
    ): XmlNodeSelection {
        val selection = reference.selection ?: rejectBinding()
        if (selection.snapshot !== tree.snapshot || selection.targetKey != target) {
            rejectBinding()
        }
        if (
            reference.reference.transforms.singleOrNull()?.canonicalization !=
                XADES_CANONICALIZATION || reference.canonicalization != XADES_CANONICALIZATION
        ) {
            rejectBinding()
        }
        if (tree.attributes(reference.reference.element, setOf("URI", "Id", "Type"))["Id"] != id) {
            rejectBinding()
        }
        return selection
    }

    private fun replay(
        selection: XmlNodeSelection,
        canonical: SignatureCanonicalWork,
        crypto: CreationCanonicalBudget<*>,
    ): ByteArray {
        val bytes = canonical.write(selection, XADES_CANONICALIZATION, isSignedInfo = false)
        crypto.charge(bytes)
        return bytes
    }

    private fun singleChild(tree: SignatureTree, parent: XmlNodeKey): XmlNodeKey =
        tree.elements(parent).singleOrNull() ?: rejectBinding()

    private fun rejectBinding(): Nothing =
        rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
}
