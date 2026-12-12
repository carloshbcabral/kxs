package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationSelection
import kotlinxmlsigner.internal.xades.policy.PlatformPolicyUriParser

/** Worker-bound inputs. The caller boundary owns the copied certificate bytes. */
internal data class XadesVerificationRequest(
    val signedProfile: XadesSignedProfile,
    val xml: String,
    val certificateDer: ByteArray,
    val requirement: XmlPayloadRequirement,
    val selection: SignatureVerificationSelection,
    val unsignedScope: XadesUnsignedScope = XadesUnsignedScope.BASE_ONLY,
) {
    val profile: XmlXadesProfile
        get() = signedProfile.base

    override fun toString(): String = "XadesVerificationRequest(profile=$profile)"
}

internal class XadesSignedProfile(
    val base: XmlXadesProfile,
    private val explicitPolicy: XmlClassicEpesPolicy? = null,
) {
    fun inspect(
        inspector: XadesProfileInspection,
        verified: SignatureEngineResult,
        certificate: ProfileCertificateIdentity,
        matcher: ReferenceDigestMatcher,
    ): XadesProfileInspectionResult =
        inspector.inspect(
            verified = verified,
            profile = base,
            expectedPolicy = policyRequirement(matcher),
            certificate = certificate,
        )

    /** Bind the local document to this operation without exposing its bytes to the inspector. */
    private fun policyRequirement(matcher: ReferenceDigestMatcher): ClassicEpesPolicyRequirement? =
        explicitPolicy?.let { policy ->
            ClassicEpesPolicyRequirement(
                identifier = policy.identifier,
                permittedSpuri = policy.permittedSpuri,
                uriParser = PlatformPolicyUriParser,
                matchesDigest = { claimed -> policy.matchesDigest(claimed, matcher) },
            )
        }

    companion object {
        val Classic = XadesSignedProfile(XmlXadesProfile.CLASSIC_BES)
        val Baseline = XadesSignedProfile(XmlXadesProfile.BASELINE_B_B)
    }
}
