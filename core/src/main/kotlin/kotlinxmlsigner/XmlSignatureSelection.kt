package kotlinxmlsigner

/** Explicit Signature selection; no first-match fallback is performed. */
public sealed interface XmlSignatureSelection {
    /** Requires exactly one ds:Signature in the complete parsed source document. */
    public data object Unique : XmlSignatureSelection

    /**
     * Selects exactly the required source path, expanded name and actual parent name.
     *
     * @property location required same-document Signature location.
     */
    public class At(
        /** Exact required Signature path, expanded QName and actual parent QName. */
        public val location: XmlElementLocation,
    ) : XmlSignatureSelection
}
