package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.DerXmlSignatureVerifier
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class XadesBindingResult(
    val result: SignatureEngineResult,
    val binding: XadesBinding,
)

/**
 * Structural ownership within the authenticated snapshot. Certificate and profile checks follow.
 */
internal sealed interface XadesBinding {
    data object NotAssessed : XadesBinding

    data class Bound(val propertiesIndex: Int, val payload: XadesDataReference) : XadesBinding

    data class Failed(
        val status: XmlXadesProfileStatus,
        val code: String,
        val propertiesIndex: Int?,
    ) : XadesBinding
}

/** One operation owns both the signature tree and the remaining selection budget. */
internal class DerXadesBindingVerifier(
    tree: SignatureTree,
    limits: SignatureOperationLimits,
    xmlOutputLimit: Int,
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
) {
    private val verifier =
        DerXmlSignatureVerifier(
            tree = tree,
            limits = limits,
            xmlOutputLimit = xmlOutputLimit,
            rsaPolicy = rsaPolicy,
        )
    private val binding = ProfileSemanticBinding(ProfileSemanticTree(tree))

    fun verify(
        signature: XmlNodeKey,
        spki: ByteArray,
        profile: XmlXadesProfile,
    ): XadesBindingResult {
        val result = verifier.verify(signature, spki)
        val outcome =
            if (result.integrityState == SignatureCheckState.VALID) {
                bind(result, profile)
            } else {
                XadesBinding.NotAssessed
            }
        return XadesBindingResult(result, outcome)
    }

    private fun bind(result: SignatureEngineResult, profile: XmlXadesProfile): XadesBinding {
        var propertiesIndex: Int? = null
        return try {
            val parts = binding.locate(result, profile, XadesUnsignedScope.BASE_ONLY)
            propertiesIndex = parts.propertiesIndex
            XadesBinding.Bound(parts.propertiesIndex, parts.payloadReference())
        } catch (failure: ProfileSemanticFailure) {
            XadesBinding.Failed(failure.status, failure.code, propertiesIndex)
        }
    }
}
