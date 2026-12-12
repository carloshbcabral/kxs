package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.crypto.DerSignatureCrypto
import kotlinxmlsigner.internal.crypto.MAX_SPKI_BYTES
import kotlinxmlsigner.internal.crypto.requireKey
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Binds the signature and its references to one worker-confined tree and caller key. */
internal class DerXmlSignatureVerifier(
    tree: SignatureTree,
    limits: SignatureOperationLimits,
    xmlOutputLimit: Int,
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    projection: SignatureProjectionRequest? = null,
    manifestLimits: XmlSignatureManifestLimits? = null,
) {
    private val engine =
        SignatureVerificationEngine(
            tree = tree,
            limits = limits,
            xmlOutputLimit = xmlOutputLimit,
            crypto =
                DerSignatureCrypto(
                    rsaPolicy = rsaPolicy,
                    limits = limits,
                    checkpoint = tree.work.checkpoint,
                ),
            projection = projection,
            manifestLimits = manifestLimits,
        )

    /** Capture before any work checkpoint. The crypto adapter checks DER before key import. */
    fun verify(
        signature: XmlNodeKey,
        spki: ByteArray,
        allowExtendedTransforms: Boolean = false,
    ): SignatureEngineResult =
        verify(
            signature = signature,
            spki = spki,
            wirePolicy = SignatureWirePolicy.BASE,
            allowExtendedTransforms = allowExtendedTransforms,
        )

    fun verify(
        signature: XmlNodeKey,
        spki: ByteArray,
        wirePolicy: SignatureWirePolicy,
        allowExtendedTransforms: Boolean = false,
    ): SignatureEngineResult {
        requireKey(spki.size in 1..MAX_SPKI_BYTES)
        return engine.verifyDirect(
            wire = wirePolicy,
            signature = signature,
            key = spki.copyOf(),
            allowExtendedTransforms = allowExtendedTransforms,
        )
    }
}
