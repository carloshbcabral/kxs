package kotlinxmlsigner.privatefixtures.multireference

internal const val MULTI_DEFAULT_ASSET: String = "assets/default.xml"
internal const val MULTI_ENVELOPE_NAMESPACE: String = "urn:envelope"
internal const val MULTI_CONTENT_NOT_INCLUDED: String = "COVERAGE.CONTENT_NOT_INCLUDED"
internal const val MULTI_COVERAGE_LOCATION_MISMATCH: String = "COVERAGE.LOCATION_MISMATCH"
internal const val MULTI_REFERENCE_LOCATION_MISMATCH: String = "REFERENCE.LOCATION_MISMATCH"
internal const val MULTI_REFERENCE_UNSUPPORTED: String = "REFERENCE.UNSUPPORTED_REFERENCE"
internal const val MULTI_INTEGRITY_VALID: String = "INTEGRITY=VALID"
internal const val MULTI_PAYLOAD_ABSENT: String = "PAYLOAD=ABSENT"
internal const val MULTI_EC256_ROLE: String = "EC_256_01"
internal const val MULTI_EC384_ROLE: String = "EC_384_01"
internal const val MULTI_EC521_ROLE: String = "EC_521_01"
internal const val MULTI_PRIVATE_READS_WITNESS: String = "PRIVATE_READS="
internal const val MULTI_EXPORT_READS_WITNESS: String = "EXPORT_READS="

internal object MultiTotals {
    const val SHARED_CASES: Int = 88
    const val ROWS_WITH_OPAQUE: Int = 89
    const val HOST_CREATIONS: Int = 70
    const val HOST_VERIFICATIONS: Int = 73
    const val ANDROID_CREATIONS: Int = 71
    const val ANDROID_VERIFICATIONS: Int = 75
    const val CONSTRUCTORS: Int = 2
    const val CAPTURES: Int = 29
    const val PORTABLE_REFERENCES: Int = 71
    const val MAXIMUM_TARGETS: Int = 16
    const val MAXIMUM_TARGET_INDEX: Int = 15
    const val OVER_LIMIT_TARGETS: Int = 17
    const val OVER_LIMIT_TARGET_INDEX: Int = 16
    const val RSA_BITS: Int = 2048
    const val FIRST_NO_UNION_CASE: Int = 7
    const val MUTATED_PATH_SENTINEL: Int = 99
    const val MAXIMUM_ASSET_BYTES: Int = 16_384
    const val HOST_ARGUMENTS: Int = 3
}
