package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.certificate.requireCertificate
import kotlinxmlsigner.internal.signature.DerXmlSignatureVerifier
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class DerXadesProfileResult(
    val result: SignatureEngineResult,
    val inspection: XadesProfileInspectionResult,
)

/** Check only the base profile and the identity of the caller's certificate. */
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
    ): DerXadesProfileResult {
        requireCertificate(certificateDer.size in 1..SignedCertificate.MAX_BYTES)
        val identity = DerProfileCertificate(certificateDer.copyOf(), tree.work.checkpoint)
        val result = verifier.verify(signature, identity.spki)
        val inspection =
            inspector.inspect(
                verified = result,
                profile = profile,
                expectedPolicy = null,
                certificate = identity,
            )
        return DerXadesProfileResult(result, inspection)
    }
}
