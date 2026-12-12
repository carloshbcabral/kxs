package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.requireCertificate
import kotlinxmlsigner.internal.crypto.ReferenceDigests
import kotlinxmlsigner.internal.signature.DerXmlSignatureVerifier
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xades.policy.PlatformPolicyUriParser
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class DerXadesProfileResult(
    val result: SignatureEngineResult,
    val inspection: XadesProfileInspectionResult,
)

/** Bind a base profile and any required explicit policy to the same verified signature. */
internal class DerXadesProfileVerifier(
    private val tree: SignatureTree,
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
    private val inspector =
        XadesProfileInspection(ProfileSemanticTree(tree), XadesUnsignedScope.BASE_ONLY)

    fun verify(
        signature: XmlNodeKey,
        certificateDer: ByteArray,
        profile: XmlXadesProfile,
    ): DerXadesProfileResult =
        inspect(
            signature = signature,
            certificateDer = certificateDer,
            profile = profile,
            expectedPolicy = null,
        )

    fun verifyClassicEpes(
        signature: XmlNodeKey,
        certificateDer: ByteArray,
        policy: XmlClassicEpesPolicy,
    ): DerXadesProfileResult {
        val digests = ReferenceDigests(checkpoint = tree.work.checkpoint)
        val requirement =
            ClassicEpesPolicyRequirement(
                identifier = policy.identifier,
                permittedSpuri = policy.permittedSpuri,
                uriParser = PlatformPolicyUriParser,
                matchesDigest = { claimed -> policy.matchesDigest(claimed, digests) },
            )
        return inspect(
            signature = signature,
            certificateDer = certificateDer,
            profile = XmlXadesProfile.CLASSIC_BES,
            expectedPolicy = requirement,
        )
    }

    private fun inspect(
        signature: XmlNodeKey,
        certificateDer: ByteArray,
        profile: XmlXadesProfile,
        expectedPolicy: ClassicEpesPolicyRequirement?,
    ): DerXadesProfileResult {
        requireCertificate(certificateDer.size in 1..SignedCertificate.MAX_BYTES)
        val identity = DerProfileCertificate(certificateDer.copyOf(), tree.work.checkpoint)
        val result = verifier.verify(signature, identity.spki)
        val inspection =
            inspector.inspect(
                verified = result,
                profile = profile,
                expectedPolicy = expectedPolicy,
                certificate = identity,
            )
        return DerXadesProfileResult(result, inspection)
    }
}
