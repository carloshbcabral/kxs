package kotlinxmlsigner.internal.signatureapi

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

/** Immutable configuration; mutable counters are created only by the executing operation. */
internal class SignatureVerificationOptions(
    val xml: XmlLimits,
    reference: XmlSignatureReferenceLimits,
    signature: XmlSignatureLimits,
    val receipt: XmlSignatureReceiptLimits,
    rsa: XmlSignatureRsaPolicy,
) {
    val reference: XmlReferenceLimits =
        XmlReferenceLimits(
            maxUriUtf8Bytes = reference.maxUriUtf8Bytes,
            maxIdValueUtf8Bytes = reference.maxIdValueUtf8Bytes,
            maxIdClaims = reference.maxIdClaims,
            maxSelectionAtoms = reference.maxSelectionAtoms,
            maxSelectionVisits = reference.maxSelectionVisits,
            maxNamespaceVisits = reference.maxNamespaceVisits,
            maxRegistryEntries = reference.maxRegistryEntries,
        )
    val signature: SignatureOperationLimits =
        SignatureOperationLimits(
            maxReferences = signature.maxReferences,
            maxTransformsPerReference = signature.maxTransformsPerReference,
            maxSignedInfoBytes = signature.maxSignedInfoBytes,
            maxReferenceBytes = signature.maxReferenceBytes,
            maxCanonicalBytes = signature.maxCanonicalBytes,
            maxSignatureLexicalCharacters = signature.maxSignatureLexicalCharacters,
            maxSignatureBytes = signature.maxSignatureBytes,
            maxDigestLexicalCharacters = signature.maxDigestLexicalCharacters,
        )
    val rsa: SignatureRsaPolicy =
        SignatureRsaPolicy(minimumBits = rsa.minimumBits, maximumBits = rsa.maximumBits)
    val projection: CanonicalProjectionLimits =
        CanonicalProjectionLimits(
            maxEvents = receipt.maxReceiptEvents,
            maxTextCharacters = receipt.maxReceiptTextCharacters,
            maxWork = receipt.maxReceiptWork,
        )
}
