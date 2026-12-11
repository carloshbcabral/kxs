package kotlinxmlsigner

/** Inclusive canonicalization algorithms for XML 1.0 input; distinct from the XML input version. */
public enum class CanonicalXmlVersion {
    /** Canonical XML 1.0, including its historical inheritance of XML-namespace attributes. */
    XML_1_0,
    /** Canonical XML 1.1: no inherited xml:id and special omitted-ancestor xml:base fixup. */
    XML_1_1,
}
