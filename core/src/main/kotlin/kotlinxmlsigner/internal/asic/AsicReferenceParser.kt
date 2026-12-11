package kotlinxmlsigner.internal.asic

import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.signature.SignatureReferenceParser
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val SIGNED_PROPERTIES_TYPE = "http://uri.etsi.org/01903#SignedProperties"
internal const val XADES_NAMESPACE = "http://uri.etsi.org/01903/v1.3.2#"

internal sealed interface AsicReference {
    data class Properties(val local: SignatureReference) : AsicReference

    data class Manifest(val local: SignatureReference) : AsicReference

    data class Member(val uri: String?, val digest: ByteArray) : AsicReference
}

internal class AsicReferenceParser(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
) {
    fun parse(key: XmlNodeKey): AsicReference {
        tree.element(key, "Reference")
        val attributes = tree.attributes(key, setOf("Id", "Type", "URI"))
        val uri = attributes["URI"]
        return when (attributes["Type"]) {
            SIGNED_PROPERTIES_TYPE -> AsicReference.Properties(localReference(key, uri))
            SignatureAlgorithms.MANIFEST -> AsicReference.Manifest(localReference(key, uri))
            null -> memberReference(key, uri)
            else -> rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
    }

    private fun localReference(key: XmlNodeKey, uri: String?): SignatureReference {
        if (uri?.startsWith('#') != true) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        val reference =
            SignatureReferenceParser(tree, limits)
                .parse(key, allowExtendedTransforms = false, allowManifest = true)
        val form = reference.parsed.form
        val isElementReference =
            form == XmlReferenceForm.SHORTHAND || form == XmlReferenceForm.XPOINTER_ID
        val transforms = reference.transforms
        val hasWholeElementTransform =
            transforms.isEmpty() || transforms.singleOrNull()?.canonicalization != null
        if (!isElementReference || !hasWholeElementTransform) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        return reference
    }

    private fun memberReference(key: XmlNodeKey, uri: String?): AsicReference.Member {
        if (uri != null && (uri.isEmpty() || uri.startsWith('#'))) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        val children = tree.elements(key)
        if (children.firstOrNull()?.let { tree.isElement(it, "Transforms") } == true) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        if (children.size != DIGEST_CHILDREN) asicShapeFailure()
        validateDigestMethod(children.first())
        val value = children.last()
        tree.element(value, "DigestValue")
        tree.attributes(value, emptySet())
        val digest =
            SignatureBase64.decode(
                lexical = tree.text(value, limits.maxDigestLexicalCharacters),
                maximumLexicalCharacters = limits.maxDigestLexicalCharacters,
                maximumDecodedBytes = SignatureAlgorithms.SHA256_BYTES,
                checkpoint = tree.work.checkpoint,
            )
        if (digest.size != SignatureAlgorithms.SHA256_BYTES) {
            rejectSignature(SignatureRejection.DIGEST_ENCODING)
        }
        return AsicReference.Member(uri = uri, digest = digest)
    }

    private fun validateDigestMethod(key: XmlNodeKey) {
        tree.element(key, "DigestMethod")
        val algorithm = tree.attributes(key, setOf("Algorithm"))["Algorithm"]
        if (algorithm != SignatureAlgorithms.SHA256) {
            rejectSignature(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM)
        }
        if (tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
    }

    private companion object {
        const val DIGEST_CHILDREN = 2
    }
}
