package kotlinxmlsigner.verification

internal enum class XmlReferenceAuditStatus {
    PENDING,
    HASH_BOUND,
}

/** Artifact capability proof is separate from the absence of a runtime resolver callback. */
internal data class XmlReferenceAuditEvidence(
    val status: XmlReferenceAuditStatus,
    val sha256: String?,
    val sourceSha256: String? = null,
    val androidClassesSha256: String? = null,
    val hostClassesSha256: String? = null,
    val dependenciesSha256: String? = null,
)

internal object XmlReferenceProbeAudit {
    // A generated declaration may replace this template only after the current audit passes.
    val evidence: XmlReferenceAuditEvidence =
        XmlReferenceAuditEvidence(status = XmlReferenceAuditStatus.PENDING, sha256 = null)
}
