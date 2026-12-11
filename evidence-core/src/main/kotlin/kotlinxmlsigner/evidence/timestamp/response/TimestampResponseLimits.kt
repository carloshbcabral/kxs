package kotlinxmlsigner.evidence.timestamp.response

internal const val RESPONSE_BYTES: Int = 131_072
internal const val TOKEN_BYTES: Int = 65_536
internal const val TST_INFO_BYTES: Int = 8192
internal const val CERTIFICATE_BYTES: Int = 16_384
internal const val CERTIFICATE_COUNT: Int = 8
internal const val CERTIFICATES_BYTES: Int = 65_536
internal const val RESPONSE_DEPTH: Int = 32
internal const val RESPONSE_NODES: Int = 4096
internal const val SIGNED_ATTRIBUTES: Int = 64
internal const val ATTRIBUTE_VALUES: Int = 16
internal const val POLICY_CHARACTERS: Int = 128
internal const val ACCEPTED_POLICIES: Int = 16
internal const val NONCE_BYTES: Int = 32
internal const val STATUS_CHARACTERS: Int = 2048
internal const val FRACTION_DIGITS: Int = 128

/** Actual constructed-wire budgets, checked after byte-bounded native materialization. */
public class TimestampStructureLimits(
    /** Maximum depth, including primitive fields; the root has depth1. */
    public val maxDepth: Int = RESPONSE_DEPTH,
    /** Maximum actual wire nodes; guessed children of primitive octets are excluded. */
    public val maxNodes: Int = RESPONSE_NODES,
) {
    init {
        require(maxDepth in 0..RESPONSE_DEPTH) { "maxDepth exceeds the response profile." }
        require(maxNodes in 0..RESPONSE_NODES) { "maxNodes exceeds the response profile." }
    }
}

/** Aggregate budgets for embedded and caller-supplied untrusted certificate candidates. */
public class TimestampCertificateLimits(
    /** Maximum complete DER bytes in one certificate. */
    public val maxCertificateBytes: Int = CERTIFICATE_BYTES,
    /** Maximum combined certificate candidates, including duplicate supplied encodings. */
    public val maxCertificates: Int = CERTIFICATE_COUNT,
    /** Maximum combined certificate DER bytes. */
    public val maxTotalCertificateBytes: Int = CERTIFICATES_BYTES,
) {
    init {
        require(maxCertificateBytes in 0..CERTIFICATE_BYTES) {
            "Certificate byte limit exceeds the profile."
        }
        require(maxCertificates in 0..CERTIFICATE_COUNT) {
            "Certificate count exceeds the profile."
        }
        require(maxTotalCertificateBytes in 0..CERTIFICATES_BYTES) {
            "Certificate total exceeds the profile."
        }
    }
}

/** Finite signed-attribute collection budgets, independent of their semantic cardinality rules. */
public class TimestampAttributeLimits(
    /** Maximum signed attributes before semantic interpretation. */
    public val maxSignedAttributes: Int = SIGNED_ATTRIBUTES,
    /** Maximum values in any signed attribute before its stricter schema is applied. */
    public val maxAttributeValues: Int = ATTRIBUTE_VALUES,
) {
    init {
        require(maxSignedAttributes in 0..SIGNED_ATTRIBUTES) {
            "Attribute count exceeds the profile."
        }
        require(maxAttributeValues in 0..ATTRIBUTE_VALUES) {
            "Attribute value count exceeds the profile."
        }
    }
}

/**
 * Response-operation profile ceilings. Values may only reduce the initial fixed limits.
 *
 * These are not universal certificate, CRL, historical-evidence or post-quantum budgets. The native
 * parser is byte-bounded before materialization; depth and node checks follow it. Each retained DER
 * component remains separately bounded and its public byte-array getter returns a defensive copy.
 * Remote status strings have a fixed aggregate budget of 2048 UTF-16 code units, after native UTF-8
 * validation; their encoded-byte precheck allows up to four bytes per code unit.
 */
public class TimestampResponseLimits(
    /** Maximum response bytes, checked before the input copy or native parsing. */
    public val maxResponseBytes: Int = RESPONSE_BYTES,
    /** Maximum embedded complete CMS token bytes. */
    public val maxTokenBytes: Int = TOKEN_BYTES,
    /** Maximum embedded TSTInfo DER content bytes. */
    public val maxTstInfoBytes: Int = TST_INFO_BYTES,
    /** Per-native-tree constructed depth and node limits. */
    public val structure: TimestampStructureLimits = TimestampStructureLimits(),
    /** Combined embedded and supplied certificate budgets. */
    public val certificates: TimestampCertificateLimits = TimestampCertificateLimits(),
    /** Signed-attribute collection budgets. */
    public val attributes: TimestampAttributeLimits = TimestampAttributeLimits(),
) {
    init {
        require(maxResponseBytes in 0..RESPONSE_BYTES) {
            "Response byte limit exceeds the profile."
        }
        require(maxTokenBytes in 0..TOKEN_BYTES) { "Token byte limit exceeds the profile." }
        require(maxTstInfoBytes in 0..TST_INFO_BYTES) { "TSTInfo byte limit exceeds the profile." }
    }
}
