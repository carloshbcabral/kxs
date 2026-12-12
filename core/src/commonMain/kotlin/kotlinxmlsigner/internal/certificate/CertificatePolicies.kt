package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.decodeToInt

/** Unmapped, unqualified policy OIDs under an initially unrestricted policy set. */
internal class CertificatePolicies {
    private var surviving: Set<String>? = null
    private var explicitAfter = Int.MAX_VALUE

    fun visit(entry: PathCertificate, isLeaf: Boolean) {
        val policies = entry.extensions[POLICIES]?.let(::read).orEmpty()
        val current = surviving?.intersect(policies) ?: policies
        surviving = current
        if (!entry.isSelfIssued || isLeaf) explicitAfter--
        val constraint = entry.extensions[POLICY_CONSTRAINTS]
        if (constraint != null) {
            val field = constraint.asSequence().children.singleOrNull()
            val tag = contextTag(0uL, constructed = false)
            if (field == null || field.tag != tag) {
                rejectPath(CertificatePathStatus.UNSUPPORTED_CONFIGURATION)
            }
            val skip = field.asPrimitive().decodeToInt(tag)
            requireCertificate(skip >= 0)
            explicitAfter = explicitAfter.coerceAtMost(skip)
        }
        if (explicitAfter <= 0) requireConstraint(current.isNotEmpty())
    }

    private fun read(element: Asn1Element): Set<String> {
        val entries = element.asSequence().children
        requireCertificate(entries.isNotEmpty())
        val policies = mutableSetOf<String>()
        for (entry in entries) {
            val field =
                entry.asSequence().children.singleOrNull()
                    ?: rejectPath(CertificatePathStatus.UNSUPPORTED_CONFIGURATION)
            val oid = certificateOid(field)
            requireSupported(oid != ANY_POLICY)
            requireCertificate(policies.add(oid))
        }
        return policies
    }

    private companion object {
        const val ANY_POLICY = "2.5.29.32.0"
    }
}
