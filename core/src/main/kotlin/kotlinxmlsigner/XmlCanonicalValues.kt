package kotlinxmlsigner

/** Provenance of a logical emitted value, not a claim about original lexical XML bytes. */
public enum class XmlCanonicalOrigin {
    /**
     * Emitted source value, or concatenation of committed source text without lexical boundaries.
     */
    SOURCE_ATOM,
    /** Actual emitted value retained from an ancestor source attribute. */
    CONTEXT_INHERITED,
    /** Actual emitted value computed by canonicalization, including xml:base fixup. */
    CONTEXT_DERIVED,
}

/**
 * Why a binding exists in the actual output-context map; declaration provenance is not inferred.
 */
public enum class XmlCanonicalNamespaceBasis {
    /** Actual output ancestor/declaration context; no source-axis fallback was used. */
    OUTPUT_CONTEXT,
    /** The predefined reserved xml binding, not a claim of an emitted declaration. */
    PREDEFINED_XML,
    /** Empty effective default context; the receipt does not distinguish an implicit seed/reset. */
    EMPTY_DEFAULT_CONTEXT,
}

/** Logical emitted attribute value and exact provenance from the completed canonical receipt. */
public class XmlCanonicalAttribute
internal constructor(
    /** Exact expanded name of the emitted attribute. */
    public val name: XmlExpandedName,
    /** Actual lexical prefix of the emitted attribute name, empty for an unprefixed name. */
    public val prefix: String,
    /** Logical canonical value; escaping belongs to serialization, not this String. */
    public val canonicalValue: String,
    /** Source/inherited/derived provenance supplied by actual output observation. */
    public val origin: XmlCanonicalOrigin,
    /**
     * Observed source attribute owner's location; null for a derived value without that identity.
     */
    public val observedOwnerLocation: XmlElementLocation?,
)

/**
 * Effective binding from the Reference's real output context, without source namespace lookup. This
 * lookup alone does not prove the original interpretation of a QName-valued String.
 */
public class XmlCanonicalNamespace
internal constructor(
    /** Exact prefix; the empty string denotes the default namespace. */
    public val prefix: String,
    /** Actual output-context namespace URI, without normalization or resource resolution. */
    public val canonicalValue: String,
    /** Distinguishes real output context from predefined reserved/empty-context seeds. */
    public val basis: XmlCanonicalNamespaceBasis,
)

/** Closed ordered canonical-view content; public consumers cannot supply new implementations. */
public sealed interface XmlPayloadContent

/**
 * Adjacent visible logical text, coalesced across omitted comments and source lexical boundaries.
 */
public class XmlCanonicalText
internal constructor(
    /** Committed logical source characters; not necessarily one contiguous canonical byte span. */
    public val canonicalValue: String,
) : XmlPayloadContent {
    /** Coalescing does not authenticate CDATA boundaries or original source-text segmentation. */
    public val origin: XmlCanonicalOrigin = XmlCanonicalOrigin.SOURCE_ATOM
}

/** A committed comment visible only when the payload policy requires comments. */
public class XmlCanonicalComment
internal constructor(
    /** Logical emitted comment value, without comment delimiters. */
    public val canonicalValue: String,
) : XmlPayloadContent {
    /** The value was observed from the actual emitted source comment. */
    public val origin: XmlCanonicalOrigin = XmlCanonicalOrigin.SOURCE_ATOM
}

/** One emitted processing instruction; it keeps its position in the visible content order. */
public class XmlCanonicalInstruction
internal constructor(
    /** Actual emitted processing instruction target. */
    public val target: String,
    /** Actual logical emitted instruction data, without target, separator or PI delimiters. */
    public val canonicalValue: String,
) : XmlPayloadContent {
    /** The target/data were observed from the actual emitted source instruction. */
    public val origin: XmlCanonicalOrigin = XmlCanonicalOrigin.SOURCE_ATOM
}
