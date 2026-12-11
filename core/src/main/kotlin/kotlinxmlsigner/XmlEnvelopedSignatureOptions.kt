package kotlinxmlsigner

import kotlinxmlsigner.internal.signature.SignatureAlgorithms

/** Explicit signature method; the key never selects or changes the requested algorithm. */
public enum class XmlSignatureAlgorithm(
    /** Exact XMLDSig SignatureMethod identifier. */
    public val uri: String,
) {
    /** RSA PKCS#1 v1.5 with SHA-256. */
    RSA_SHA256(SignatureAlgorithms.RSA_SHA256),
    /** ECDSA with SHA-256 on a supported NIST prime curve. */
    ECDSA_SHA256(SignatureAlgorithms.ECDSA_SHA256),
    /** ECDSA with SHA-384 on a supported NIST prime curve. */
    ECDSA_SHA384(SignatureAlgorithms.ECDSA_SHA384),
    /** ECDSA with SHA-512 on a supported NIST prime curve. */
    ECDSA_SHA512(SignatureAlgorithms.ECDSA_SHA512),
}

/** Explicit canonicalization for signature creation; no algorithm is inferred from XML. */
public enum class XmlSignatureCanonicalizationAlgorithm(
    /** Exact XML signature algorithm identifier written into the generated XML. */
    public val uri: String,
) {
    /** Inclusive Canonical XML 1.0 without comments. */
    INCLUSIVE_1_0(SignatureAlgorithms.C14N10),
    /** Inclusive Canonical XML 1.0 with eligible comments. */
    INCLUSIVE_1_0_WITH_COMMENTS(SignatureAlgorithms.C14N10_COMMENTS),
    /** Inclusive Canonical XML 1.1 without comments. */
    INCLUSIVE_1_1(SignatureAlgorithms.C14N11),
    /** Inclusive Canonical XML 1.1 with eligible comments. */
    INCLUSIVE_1_1_WITH_COMMENTS(SignatureAlgorithms.C14N11_COMMENTS),
    /** Exclusive Canonical XML 1.0 without comments and with an empty prefix list. */
    EXCLUSIVE_1_0(SignatureAlgorithms.EXCLUSIVE),
    /** Exclusive Canonical XML 1.0 with eligible comments and an empty prefix list. */
    EXCLUSIVE_1_0_WITH_COMMENTS(SignatureAlgorithms.EXCLUSIVE_COMMENTS),
}

/** The two admitted whole-document URI forms have different comment eligibility. */
public enum class XmlWholeDocumentReference(
    /** Exact URI attribute value; neither form authorizes external resource retrieval. */
    public val uri: String,
) {
    /** Empty URI dereferencing excludes comments before canonicalization. */
    EMPTY(""),
    /** The root XPointer retains comments for the explicit canonicalization transform. */
    XPOINTER_ROOT("#xpointer(/)"),
}

/**
 * Immutable configuration for one enveloped signature with SHA-256 Reference digests.
 *
 * Both canonicalization methods are explicit. Empty-URI dereferencing never commits comments,
 * including when a WithComments method is selected. Exclusive methods use an empty prefix list.
 */
public class XmlEnvelopedSignatureOptions(
    /** Canonicalization applied to the generated SignedInfo in its final namespace context. */
    public val signedInfoCanonicalization: XmlSignatureCanonicalizationAlgorithm =
        XmlSignatureCanonicalizationAlgorithm.EXCLUSIVE_1_0,
    /** Canonicalization applied after the owning-signature subtraction transform. */
    public val referenceCanonicalization: XmlSignatureCanonicalizationAlgorithm =
        XmlSignatureCanonicalizationAlgorithm.EXCLUSIVE_1_0,
    /** Whole-document reference form; comments remain present in the serialized XML. */
    public val reference: XmlWholeDocumentReference = XmlWholeDocumentReference.EMPTY,
    /** Signature hash and key family, independent of the SHA-256 Reference digest method. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
)
