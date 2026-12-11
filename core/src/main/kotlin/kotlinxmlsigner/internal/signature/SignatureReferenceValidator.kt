package kotlinxmlsigner.internal.signature

import java.security.MessageDigest
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionCollector
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.transform.Base64ReferenceTransform
import kotlinxmlsigner.internal.transform.BooleanXPathParameters
import kotlinxmlsigner.internal.transform.EnvelopedSignatureTransform
import kotlinxmlsigner.internal.transform.XPathFilter2Parameters
import kotlinxmlsigner.internal.xml.XmlElement

/**
 * Resolves once, transforms original identities and checks every direct authenticated reference.
 */
internal class SignatureReferenceValidator(
    private val tree: SignatureTree,
    private val canonicalWork: SignatureCanonicalWork,
    private val crypto: SignatureCrypto,
    private val projection: SignatureProjectionRequest? = null,
    private val isManifestAllowed: Boolean = false,
) {
    fun check(reference: SignatureReference, index: Int = 0): SignatureReferenceCheck =
        try {
            checkDigest(reference, index)
        } catch (failure: SignatureOperationException) {
            rejected(reference, SignatureFailure.Shape(failure.reason))
        } catch (failure: XmlReferenceException) {
            rejected(reference, SignatureFailure.Reference(failure.reason))
        } catch (failure: XmlProcessingException) {
            rejected(reference, SignatureFailure.Xml(failure.reason))
        } catch (failure: CanonicalProjectionException) {
            rejected(reference, SignatureFailure.Projection(failure.reason))
        }

    private fun checkDigest(reference: SignatureReference, index: Int): SignatureReferenceCheck {
        tree.work.checkpoint()
        val input =
            XmlReferenceSelection.resolve(
                snapshot = tree.snapshot,
                parsed = reference.parsed,
                work = tree.work,
            )
        val isManifest = isManifestTarget(input)
        if (isManifest && !isManifestAllowed) {
            rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
        }
        if (reference.transforms.singleOrNull()?.algorithm == Base64ReferenceTransform.ALGORITHM) {
            return checkDecodedReference(reference, input)
        }
        val selection = applyTransforms(input, reference.transforms)
        val method =
            reference.transforms.lastOrNull()?.canonicalization
                ?: SignatureCanonicalization(uri = SignatureAlgorithms.C14N10)
        val collector =
            if (!isManifest && projection != null && projection.referenceIndex == index) {
                CanonicalProjectionCollector(tree.snapshot, projection.target, projection.budget)
            } else {
                null
            }
        val canonical =
            canonicalWork.write(
                selection = selection,
                method = method,
                isSignedInfo = false,
                projection = collector,
            )
        val digest = crypto.digest(canonical)
        val isMatching = MessageDigest.isEqual(digest, reference.digestValue)
        tree.work.checkpoint()
        return SignatureReferenceCheck(
            reference = reference,
            state = if (isMatching) SignatureCheckState.VALID else SignatureCheckState.INVALID,
            selection = selection,
            canonicalization = method,
            projection = if (isMatching) collector?.receipt() else null,
        )
    }

    private fun applyTransforms(
        input: XmlNodeSelection,
        transforms: List<SignatureTransform>,
    ): XmlNodeSelection {
        var selection = input
        for (transform in transforms) {
            tree.work.selectionVisit()
            selection =
                when (transform.algorithm) {
                    SignatureAlgorithms.ENVELOPED -> {
                        EnvelopedSignatureTransform.apply(
                            input = selection,
                            transformElement = transform.element,
                            work = tree.work,
                        )
                    }
                    BooleanXPathParameters.ALGORITHM -> {
                        BooleanXPathParameters.read(tree, transform.element)
                            .apply(selection, tree.work)
                    }
                    XPathFilter2Parameters.ALGORITHM -> {
                        XPathFilter2Parameters.read(tree, transform.element)
                            .apply(selection, tree.work)
                    }
                    else -> {
                        if (transform.canonicalization == null) {
                            rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
                        }
                        selection
                    }
                }
        }
        return selection
    }

    private fun checkDecodedReference(
        reference: SignatureReference,
        selection: XmlNodeSelection,
    ): SignatureReferenceCheck {
        val decoded = canonicalWork.decodeReference(selection)
        val digest = crypto.digest(decoded)
        val isMatching = MessageDigest.isEqual(digest, reference.digestValue)
        tree.work.checkpoint()
        return SignatureReferenceCheck(
            reference = reference,
            state = if (isMatching) SignatureCheckState.VALID else SignatureCheckState.INVALID,
        )
    }

    private fun isManifestTarget(selection: XmlNodeSelection): Boolean {
        val target = selection.targetKey ?: return false
        val node = tree.snapshot.record(target).node
        return node is XmlElement &&
            node.name.namespaceUri == SignatureAlgorithms.NAMESPACE &&
            node.name.localName == "Manifest"
    }

    private fun rejected(
        reference: SignatureReference,
        failure: SignatureFailure,
    ): SignatureReferenceCheck =
        SignatureReferenceCheck(
            reference = reference,
            state = SignatureCheckState.NOT_EVALUATED,
            failure = failure,
        )
}
