package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element

private const val DIRECTORY_NAME = 4uL

/** Directory names are the supported subtree form. Enforce every issuer's constraints. */
internal class NameConstraints(element: Asn1Element) {
    private val permitted: List<CertificateName>
    private val excluded: List<CertificateName>

    init {
        val fields = element.asSequence().children
        requireCertificate(fields.size in 1..2)
        val first = fields.first().takeIf { it.tag == contextTag(0uL) }
        val last = fields.last().takeIf { it.tag == contextTag(1uL) }
        requireCertificate(listOfNotNull(first, last).size == fields.size)
        permitted = first?.let(::subtrees).orEmpty()
        excluded = last?.let(::subtrees).orEmpty()
    }

    fun check(path: List<PathCertificate>, issuer: Int, checkpoint: () -> Unit) {
        for (index in 0 until issuer) {
            checkpoint()
            val entry = path[index]
            if (index != 0 && entry.isSelfIssued) continue
            // Do not ignore a directoryName potentially carried by a subject alternative name.
            requireSupported(entry.extensions[ALT_NAME] == null)
            requireConstraint(excluded.none { entry.subject.within(it) })
            requireConstraint(permitted.isEmpty() || permitted.any { entry.subject.within(it) })
        }
    }

    private fun subtrees(wrapper: Asn1Element): List<CertificateName> {
        val entries = wrapper.asStructure().children
        requireCertificate(entries.isNotEmpty())
        return entries.map { entry ->
            val base = entry.asSequence().children.singleOrNull()
            if (base == null || base.tag != contextTag(DIRECTORY_NAME)) {
                rejectPath(CertificatePathStatus.UNSUPPORTED_CONFIGURATION)
            }
            val name = base.asStructure().children.singleOrNull() ?: rejectCertificate()
            CertificateName.read(name).also { requireSupported(it.isComparable()) }
        }
    }
}
