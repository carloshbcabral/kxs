package kotlinxmlsigner

import java.util.Collections

/** Actual canonicalization metadata, without changing signed parameters. */
public class XmlSignatureCanonicalization
internal constructor(
    /** Exact admitted canonicalization algorithm URI. */
    public val uri: String,
    inclusiveNamespacePrefixes: Set<String>?,
) {
    /**
     * Owned unmodifiable effective prefix set, or null when inapplicable to the algorithm. An empty
     * Exclusive set does not prove whether an empty parameter was lexically present in the source.
     */
    public val inclusiveNamespacePrefixes: Set<String>? = inclusiveNamespacePrefixes?.let {
        Collections.unmodifiableSet(LinkedHashSet(it))
    }
}

/** One direct SignedInfo Reference result; an invalid digest can have no exceptional failure. */
public class XmlSignatureReferenceResult
internal constructor(
    /** Zero-based direct Reference index in observed SignedInfo order; consult signature states. */
    public val index: Int,
    /** Actual check state; a processing rejection remains NOT_EVALUATED with its failure. */
    public val state: XmlSignatureCheckState,
    /**
     * Actual XML canonicalization when retained by the completed check. Raw detached octets use
     * null because no canonicalization occurs. Null also occurs after a processing rejection; it
     * does not prove that no canonicalization work was attempted.
     */
    public val canonicalization: XmlSignatureCanonicalization?,
    /** Typed processing failure, or null for a normal digest comparison result. */
    public val failure: XmlSignatureFailure?,
) {
    init {
        require(index >= 0) { "Reference index must be non-negative." }
    }
}

/**
 * Observed witness metadata; source positions and ancestor locations are not independently signed.
 */
public class XmlPayloadCoverageWitness
internal constructor(
    /**
     * The one direct Reference supplying complete coverage; partial witnesses are never unioned.
     */
    public val referenceIndex: Int,
    /** The actual canonicalization of that Reference, not SignedInfo's canonicalization. */
    public val canonicalization: XmlSignatureCanonicalization,
    /** Required element's observed path, expanded QName and actual parent QName. */
    public val observedLocation: XmlElementLocation,
    /** Exact actual enveloped transform owner removed when permitted; not every ds:Signature. */
    public val excludedOwningSignature: XmlElementLocation?,
) {
    init {
        require(referenceIndex >= 0) { "Witness reference index must be non-negative." }
    }
}

/** Required application coverage, retained separately from cryptographic check states. */
public class XmlPayloadCoverage
internal constructor(
    /** MATCH alone does not establish trust or admit content without valid integrity. */
    public val state: XmlPayloadCoverageState,
    /** Safe coverage/receipt failure when applicable; never a native exception. */
    public val failure: XmlSignatureFailure?,
    /** The chosen observed witness when available, including on an evaluated mismatch. */
    public val witness: XmlPayloadCoverageWitness?,
) {
    init {
        require(state != XmlPayloadCoverageState.MATCH || (failure == null && witness != null)) {
            "Matching coverage requires an actual witness and no failure."
        }
    }
}
