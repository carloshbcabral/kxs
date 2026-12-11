package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/**
 * One Signature over distinct nonoverlapping same-document XML subtrees.
 *
 * Both canonicalizations use Exclusive 1.0 without comments and Reference digests use SHA-256.
 * Targets cannot include the root or the inserted Signature. The caller must keep the borrowed
 * input list stable during bounded construction; the operation retains only its private copy.
 *
 * @param targets ordered target descriptors, copied before use.
 * @property signatureAlgorithm explicit existing method used to sign SignedInfo.
 * @param maximumTargets construction copy cap, separately rechecked against operation limits.
 */
public class XmlSameDocumentSignatureOptions(
    targets: List<XmlSameDocumentReferenceTarget>,
    /** Explicit existing signature method; neither XML nor a key selects it implicitly. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    maximumTargets: Int = 16,
) {
    /** Privately copied unmodifiable descriptors, in their requested SignedInfo order. */
    public val targets: List<XmlSameDocumentReferenceTarget> =
        signatureInputCopy(
            values = targets,
            maximumEntries = maximumTargets,
            inputName = "targets",
            validate = {},
        )
}
