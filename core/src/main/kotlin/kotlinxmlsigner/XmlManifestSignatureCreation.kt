package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/** One ordered reference in SignedInfo or a Manifest. */
public sealed interface XmlManifestCreationTarget {
    /** An independently described existing payload or a new Manifest ID. */
    public val id: String

    /** A lookup key for a supplied payload descriptor. */
    public class Payload(override val id: String) : XmlManifestCreationTarget

    /** A lookup key for a supplied Manifest declaration. */
    public class Manifest(override val id: String) : XmlManifestCreationTarget
}

/** One new Manifest declaration; nested Manifest relationships are expressed as references. */
public class XmlManifestCreationDefinition(
    /** Exact new unqualified Id value. */
    public val id: String,
    references: List<XmlManifestCreationTarget>,
) {
    /** Privately copied reference descriptors in Manifest order. */
    public val references: List<XmlManifestCreationTarget> =
        signatureInputCopy(
            values = references,
            maximumEntries = MAX_MANIFEST_INPUTS,
            inputName = "references",
            validate = {},
        )
}

/** Explicit sources, graph, algorithms and limits for one same-document signature. */
public class XmlManifestSignatureOptions(
    payloads: List<XmlSameDocumentReferenceTarget>,
    roots: List<XmlManifestCreationTarget>,
    manifests: List<XmlManifestCreationDefinition>,
    /** Explicit Android JCA signature method. Every digest uses SHA-256. */
    public val signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    /** Manifest depth and cumulative traversal budgets. */
    public val manifestLimits: XmlSignatureManifestLimits = XmlSignatureManifestLimits(),
) {
    /** Exact payload locations and bare-ID references; the input list is copied. */
    public val payloads: List<XmlSameDocumentReferenceTarget> =
        signatureInputCopy(
            values = payloads,
            maximumEntries = MAX_MANIFEST_INPUTS,
            inputName = "payloads",
            validate = {},
        )

    /** Ordered SignedInfo references; the input list is copied. */
    public val roots: List<XmlManifestCreationTarget> =
        signatureInputCopy(
            values = roots,
            maximumEntries = MAX_MANIFEST_INPUTS,
            inputName = "roots",
            validate = {},
        )

    /** New Manifest declarations; the input list is copied. */
    public val manifests: List<XmlManifestCreationDefinition> =
        signatureInputCopy(
            values = manifests,
            maximumEntries = MAX_MANIFEST_INPUTS,
            inputName = "manifests",
            validate = {},
        )
}

/** Creation issues either complete self-verified XML or a typed failure. */
public sealed interface XmlManifestSignatureCreation {
    /** Complete output after direct and Manifest digest revalidation. */
    public class Created
    internal constructor(
        /** The complete original document with one generated signature. */
        public val xml: String,
    ) : XmlManifestSignatureCreation

    /** Creation stopped without publishing a document. */
    public class Rejected
    internal constructor(
        /** The existing closed XML, reference or signature failure. */
        public val failure: XmlSignatureFailure,
    ) : XmlManifestSignatureCreation
}

private const val MAX_MANIFEST_INPUTS = 4_096
