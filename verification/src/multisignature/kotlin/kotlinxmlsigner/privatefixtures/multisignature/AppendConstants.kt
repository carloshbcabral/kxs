package kotlinxmlsigner.privatefixtures.multisignature

internal const val APPEND_DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val APPEND_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
internal const val APPEND_ENVELOPE: String = "urn:envelope"
internal const val APPEND_PAYLOAD: String = "urn:payload"
internal const val APPEND_OLD_RSA: String = "RSA_2048_01"
internal const val APPEND_NEW_RSA: String = "RSA_2048_02"
internal const val APPEND_EC256: String = "EC_256_01"
internal const val APPEND_EC384: String = "EC_384_01"
internal const val APPEND_EC521: String = "EC_521_01"
internal const val APPEND_SELECTION_FAILURE: String = "SIGNATURE.SIGNATURE_SELECTION"
internal const val APPEND_PRESERVATION_FAILURE: String = "SIGNATURE.SIGNATURE_PROCESSING_FAILURE"
internal const val APPEND_UNSUPPORTED: String = "REFERENCE.UNSUPPORTED_REFERENCE"
internal const val APPEND_CANONICAL_LIMIT: String = "SIGNATURE.CANONICAL_BYTES_LIMIT"
internal const val APPEND_PRIVATE_UNTOUCHED: String = "PRIVATE_READS=0"
internal const val APPEND_PUBLIC_DECLARATION_ASSET: String = "public-fixture-declaration.tsv"

/** Predeclared literal values; no value is calibrated from an append result. */
internal object AppendGoldens {
    const val OLD_BYTES: Int = 1687
    const val OUTPUT_BYTES: Int = 3107
    const val SIGNED_INFO_BYTES: Int = 996
    const val REFERENCE_BYTES: Int = 71
    const val VERIFICATION_BYTES: Int = 1130
    const val GENERATION_REFERENCE_BYTES: Int = 134
    const val PREFLIGHT_BYTES: Int = 3524
    const val RESERVED_BYTES: Int = 2260
    const val CANONICAL_BYTES: Int = 5784
    const val SIGNATURE_BYTES: Int = 256
    const val SIGNATURE_LEXICAL: Int = 344
}

internal object AppendTotals {
    const val SHARED: Int = 42
    const val POSITIVE_CASES: Int = 14
    const val SELECTION_CASES: Int = 5
    const val TAMPER_CASES: Int = 3
    const val GUARD_CASES: Int = 12
    const val QUOTA_CASES: Int = 8
    const val ROWS: Int = 43
    const val CREATIONS: Int = 34
    const val VERIFICATIONS: Int = 51
    const val ANDROID_CREATIONS: Int = 35
    const val ANDROID_VERIFICATIONS: Int = 53
    const val CAPTURES: Int = 17
    const val REFERENCES: Int = 66
    const val MAXIMUM_ASSET_BYTES: Int = 32_768
    const val HOST_ARGUMENTS: Int = 3
    const val OLD_SLOT: Int = 1
    const val NEW_SLOT: Int = 2
    const val DUPLICATE_SLOT: Int = 3
    const val RSA_BYTES: Int = 256
    const val EC256_BYTES: Int = 64
    const val EC384_BYTES: Int = 96
    const val EC521_BYTES: Int = 132
}
