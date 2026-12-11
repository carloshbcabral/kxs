package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.transform.Base64ReferenceTransform
import kotlinxmlsigner.internal.transform.BooleanXPathParameters
import kotlinxmlsigner.internal.transform.XPathFilter2Parameters
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Admits one optional selection transform followed by optional terminal canonicalization. */
internal class SignatureTransformParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun parse(key: XmlNodeKey): List<SignatureTransform> =
        parse(key, allowExtendedTransforms = false)

    fun parse(key: XmlNodeKey, allowExtendedTransforms: Boolean): List<SignatureTransform> {
        tree.element(key, "Transforms")
        tree.attributes(key, emptySet())
        val children = tree.elements(key)
        if (children.isEmpty()) rejectSignature(SignatureRejection.STRUCTURE)
        val result = ArrayList<SignatureTransform>()
        for (child in children) {
            tree.work.selectionVisit()
            if (result.size >= limits.maxTransformsPerReference) {
                rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
            }
            tree.element(child, "Transform")
            val attributes = tree.attributes(child, setOf("Algorithm"))
            val uri = attributes["Algorithm"] ?: rejectSignature(SignatureRejection.STRUCTURE)
            val transform = transform(child, uri, allowExtendedTransforms)
            if (!isAdmitted(result, transform)) {
                rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
            result.add(transform)
        }
        return snapshotList(result)
    }

    private fun transform(
        key: XmlNodeKey,
        uri: String,
        allowExtendedTransforms: Boolean,
    ): SignatureTransform =
        when (uri) {
            SignatureAlgorithms.ENVELOPED -> {
                if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
                }
                SignatureTransform(element = key, algorithm = uri)
            }
            Base64ReferenceTransform.ALGORITHM -> {
                if (!allowExtendedTransforms) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
                }
                if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
                }
                SignatureTransform(element = key, algorithm = uri)
            }
            BooleanXPathParameters.ALGORITHM -> {
                if (!allowExtendedTransforms) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
                }
                BooleanXPathParameters.read(tree, key)
                SignatureTransform(element = key, algorithm = uri)
            }
            XPathFilter2Parameters.ALGORITHM -> {
                if (!allowExtendedTransforms) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
                }
                XPathFilter2Parameters.read(tree, key)
                SignatureTransform(element = key, algorithm = uri)
            }
            else -> {
                if (SignatureAlgorithms.canonicalization(uri) == null) {
                    rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
                }
                SignatureTransform(
                    element = key,
                    algorithm = uri,
                    canonicalization = SignatureCanonicalizationParser(tree).parse(key),
                )
            }
        }

    private fun isAdmitted(
        previous: List<SignatureTransform>,
        current: SignatureTransform,
    ): Boolean =
        previous.isEmpty() ||
            (previous.size == 1 &&
                previous.single().canonicalization == null &&
                previous.single().algorithm != Base64ReferenceTransform.ALGORITHM &&
                current.canonicalization != null)
}
