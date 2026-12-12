package kotlinxmlsigner.internal.certificate

import kotlin.time.Instant

/** Ordered, explicit offline inputs only. No issuer discovery, revocation or implicit trust. */
internal class CertificatePaths(private val checkpoint: () -> Unit) {
    private val signatures = CertificateSignatures(checkpoint = checkpoint)

    fun assess(
        signer: ByteArray,
        path: List<ByteArray>,
        anchors: List<ByteArray>,
        date: Instant,
    ): CertificatePathStatus = assessPath {
        acceptedAnchor(PathInputs(signer, path, anchors), date)
    }

    /** Return only an explicitly supplied anchor that verified the terminal certificate. */
    fun acceptedAnchor(inputs: PathInputs, date: Instant): ByteArray {
        checkpoint()
        inputs.check()
        val chain =
            inputs.certificates.map { PathCertificate.read(it, isAnchor = false, checkpoint) }
        val trusted = inputs.trusted.map { PathCertificate.read(it, isAnchor = true, checkpoint) }
        trusted.forEach { it.extensions.checkAnchor() }
        val candidates = issuers(chain, trusted)
        if (date !in firstDate..lastDate) rejectPath(CertificatePathStatus.DATE_OUT_OF_RANGE)
        chain.forEach { it.validity.check(date) }
        val selected = validate(chain, candidates)
        checkpoint()
        return inputs.trusted[trusted.indexOf(selected)].copyOf()
    }

    private fun issuers(
        chain: List<PathCertificate>,
        anchors: List<PathCertificate>,
    ): List<PathCertificate> {
        for (index in 0 until chain.lastIndex) {
            checkpoint()
            val name = chain[index].issuer
            if (chain[index + 1].subject != name) {
                val hasIssuer =
                    chain.any { it.subject == name } || anchors.any { it.subject == name }
                if (hasIssuer) {
                    rejectPath(CertificatePathStatus.MISORDERED_PATH)
                }
                rejectPath(CertificatePathStatus.INCOMPLETE_PATH)
            }
        }
        val candidates = anchors.filter { it.subject == chain.last().issuer }
        if (candidates.isEmpty()) rejectPath(CertificatePathStatus.UNRESOLVED_ISSUER)
        return candidates
    }

    private fun validate(
        chain: List<PathCertificate>,
        anchors: List<PathCertificate>,
    ): PathCertificate {
        var selected: PathCertificate? = null
        val policies = CertificatePolicies()
        for (index in chain.indices.reversed()) {
            checkpoint()
            val entry = chain[index]
            val issuers = if (index == chain.lastIndex) anchors else listOf(chain[index + 1])
            val signer =
                issuers.firstOrNull { signedBy(entry, it) }
                    ?: rejectPath(CertificatePathStatus.INVALID_SIGNATURE)
            if (index == chain.lastIndex) selected = signer
            val extensions = entry.extensions
            extensions.checkPath(isIssuer = index != 0)
            if (index > 0) {
                val intermediates = (1 until index).count { !chain[it].isSelfIssued }
                extensions.pathLength?.let { requireConstraint(intermediates <= it) }
            }
            extensions[NAME_CONSTRAINTS]?.let { element ->
                val constraints = certificateDer { NameConstraints(element) }
                constraints.check(path = chain, issuer = index, checkpoint = checkpoint)
            }
            certificateDer { policies.visit(entry, isLeaf = index == 0) }
        }
        return checkNotNull(selected)
    }

    private fun signedBy(entry: PathCertificate, issuer: PathCertificate): Boolean {
        checkpoint()
        if (!entry.canUse(issuer)) return false
        return try {
            signatures.verifySigned(entry.envelope, issuer.spki)
        } catch (failure: CertificateSignatureException) {
            // Same-name anchors may have different key widths or curves.
            if (failure.reason != CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING) {
                throw failure
            }
            false
        }
    }

    private companion object {
        val firstDate = Instant.fromEpochMilliseconds(Long.MIN_VALUE)
        val lastDate = Instant.fromEpochMilliseconds(Long.MAX_VALUE)
    }
}
