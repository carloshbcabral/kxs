package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val VALIDATION_DATA_NAMESPACE = "http://uri.etsi.org/01903/v1.4.1#"

/** Supported singleton timestamp and optional evidence siblings in one verified container. */
internal fun baselineEvidenceStamp(
    tree: ProfileSemanticTree,
    children: List<XmlNodeKey>,
): List<XmlNodeKey> {
    var timestamp: XmlNodeKey? = null
    var previous: XmlNodeKey? = null
    for (child in children) {
        when {
            tree.named(child, "SignatureTimeStamp") -> {
                if (timestamp != null) semanticUnsupported("MULTIPLE_TIMESTAMP_PROPERTIES")
                timestamp = child
            }
            tree.named(
                key = child,
                local = "TimeStampValidationData",
                namespace = VALIDATION_DATA_NAMESPACE,
            ) -> {
                if (timestamp == null || previous != timestamp) {
                    semanticReject("TIMESTAMP_VALIDATION_DATA_NOT_ADJACENT")
                }
            }
            tree.named(child, "CertificateValues") || tree.named(child, "RevocationValues") -> {
                // The shared evidence reader checks singleton containers, types and byte limits.
            }
            else -> {
                semanticUnsupported("ADDITIONAL_UNSIGNED_PROPERTY")
            }
        }
        previous = child
    }
    return listOf(timestamp ?: semanticReject("MISSING_SIGNATURE_TIMESTAMP"))
}
