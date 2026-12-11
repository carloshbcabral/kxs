package kotlinxmlsigner.evidence.certificate

import java.io.ByteArrayInputStream
import java.security.InvalidAlgorithmParameterException
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.PKIXReason
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.InvalidKeySpecException
import java.security.spec.InvalidParameterSpecException
import java.util.Date
import kotlin.time.Instant

private const val KEY_CERT_SIGN_INDEX = 5
private val UNSUPPORTED_ANCHOR_CONSTRAINTS =
    setOf("2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54")

// DER arrays and native certificates retain identity; do not add shallow copy or value equality.
// Revisit only with a qualified immutable certificate representation.
@Suppress("detekt.UseDataClass")
internal class PathCertificate(
    val der: ByteArray,
    val certificate: X509Certificate,
    val validity: CertificateValidity,
)

internal object OfflinePathEngine {
    fun assess(
        signer: ByteArray,
        snapshot: PathSnapshot,
        checkpoint: () -> Unit,
    ): AcceptedPathEvidence {
        checkpoint()
        if (snapshot.path.isEmpty()) rejectPath(OfflinePathStatus.EMPTY_PATH)
        if (snapshot.anchors.isEmpty()) rejectPath(OfflinePathStatus.NO_ANCHORS)
        if (!snapshot.path.first().contentEquals(signer)) {
            rejectPath(OfflinePathStatus.LEAF_MISMATCH)
        }
        duplicates(snapshot.path, OfflinePathStatus.DUPLICATE_PATH_CERTIFICATE, checkpoint)
        duplicates(snapshot.anchors, OfflinePathStatus.DUPLICATE_ANCHOR, checkpoint)
        if (snapshot.anchors.any { it.contentEquals(signer) }) {
            rejectPath(OfflinePathStatus.LEAF_AS_ANCHOR)
        }
        if (snapshot.path.any { path -> snapshot.anchors.any { it.contentEquals(path) } }) {
            rejectPath(OfflinePathStatus.ANCHOR_IN_PATH)
        }
        val factory = CertificateFactory.getInstance("X.509")
        val path =
            snapshot.path.map {
                read(bytes = it, factory = factory, isAnchor = false, checkpoint = checkpoint)
            }
        val anchors =
            snapshot.anchors.map {
                read(bytes = it, factory = factory, isAnchor = true, checkpoint = checkpoint)
            }
        anchorConstraints(anchors, checkpoint)
        order(path, anchors, checkpoint)
        if (
            snapshot.date < Instant.fromEpochMilliseconds(Long.MIN_VALUE) ||
                snapshot.date > Instant.fromEpochMilliseconds(Long.MAX_VALUE)
        ) {
            rejectPath(OfflinePathStatus.DATE_OUT_OF_RANGE)
        }
        exactDate(path, snapshot.date, checkpoint)
        // Date is lossy. Every path validity comparison above used the caller's complete Instant.
        val milliseconds = snapshot.date.toEpochMilliseconds()
        val explicitAnchors = anchors.map { TrustAnchor(it.certificate, null) }.toSet()
        val parameters = PKIXParameters(explicitAnchors)
        parameters.date = Date(milliseconds)
        parameters.isRevocationEnabled = false
        parameters.initialPolicies = emptySet()
        parameters.isExplicitPolicyRequired = false
        parameters.isPolicyMappingInhibited = false
        parameters.isAnyPolicyInhibited = false
        // No builder, CertStore, checker, revocation inputs, URI or implicit trust-store input.
        checkpoint()
        val certPath = factory.generateCertPath(path.map { it.certificate })
        val validator = CertPathValidator.getInstance("PKIX")
        checkpoint()
        val result = validator.validate(certPath, parameters)
        checkpoint()
        if (result !is PKIXCertPathValidatorResult) {
            rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
        }
        val selected =
            result.trustAnchor.trustedCert
                ?: rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
        val selectedDer = selected.encoded
        val actual =
            anchors.singleOrNull { it.der.contentEquals(selectedDer) }
                ?: rejectPath(OfflinePathStatus.EXECUTION_FAILURE)
        return AcceptedPathEvidence(snapshot, actual.der)
    }

    private fun anchorConstraints(anchors: List<PathCertificate>, checkpoint: () -> Unit) {
        for (anchor in anchors) {
            checkpoint()
            // PKIX receives a CA trust anchor, not the anchor certificate as a path element.
            // These certificate-carried constraint inputs are not represented in this profile.
            if (
                UNSUPPORTED_ANCHOR_CONSTRAINTS.any {
                    anchor.certificate.getExtensionValue(it) != null
                }
            ) {
                rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
            }
            val usage = anchor.certificate.keyUsage
            if (
                anchor.certificate.basicConstraints < 0 ||
                    (usage != null && usage.getOrNull(KEY_CERT_SIGN_INDEX) != true)
            ) {
                rejectPath(OfflinePathStatus.INVALID_CONSTRAINTS)
            }
        }
    }

    private fun read(
        bytes: ByteArray,
        factory: CertificateFactory,
        isAnchor: Boolean,
        checkpoint: () -> Unit,
    ): PathCertificate {
        checkpoint()
        val native = NativePathCertificateReader.read(bytes, isAnchor, checkpoint)
        val stream = ByteArrayInputStream(bytes)
        val certificate = factory.generateCertificate(stream)
        checkpoint()
        if (
            certificate !is X509Certificate ||
                stream.available() != 0 ||
                !certificate.encoded.contentEquals(bytes)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        NativeCertificateValidity.agreement(native.validity, certificate)
        CertificatePublicKeyPolicy.agreement(native.key, certificate.publicKey, checkpoint)
        return PathCertificate(bytes, certificate, native.validity)
    }

    private fun duplicates(
        values: List<ByteArray>,
        reason: OfflinePathStatus,
        checkpoint: () -> Unit,
    ) {
        for (index in values.indices) {
            checkpoint()
            if ((0 until index).any { values[it].contentEquals(values[index]) }) rejectPath(reason)
        }
    }

    private fun order(
        path: List<PathCertificate>,
        anchors: List<PathCertificate>,
        checkpoint: () -> Unit,
    ) {
        for (index in 0 until path.lastIndex) {
            checkpoint()
            val issuer = path[index].certificate.issuerX500Principal
            if (issuer != path[index + 1].certificate.subjectX500Principal) {
                val hasSuppliedIssuerElsewhere =
                    path.any { it.certificate.subjectX500Principal == issuer } ||
                        anchors.any { it.certificate.subjectX500Principal == issuer }
                rejectPath(
                    if (hasSuppliedIssuerElsewhere) {
                        OfflinePathStatus.MISORDERED_PATH
                    } else {
                        OfflinePathStatus.INCOMPLETE_PATH
                    },
                )
            }
        }
        val tail = path.last().certificate
        if (anchors.none { it.certificate.subjectX500Principal == tail.issuerX500Principal }) {
            // Issuer names alone cannot establish whether an omitted intermediate or wrong anchor
            // caused this terminal gap. Do not invent an unprovable causal classification.
            rejectPath(OfflinePathStatus.UNRESOLVED_ISSUER)
        }
    }

    private fun exactDate(
        path: List<PathCertificate>,
        date: Instant,
        checkpoint: () -> Unit,
    ) {
        for (entry in path) {
            checkpoint()
            if (date < entry.validity.notBefore) {
                rejectPath(OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE)
            }
            if (date > entry.validity.notAfter) rejectPath(OfflinePathStatus.EXPIRED_AT_CALLER_DATE)
        }
    }

    fun classify(failure: CertPathValidatorException): OfflinePathStatus =
        when (failure.reason) {
            PKIXReason.NO_TRUST_ANCHOR -> OfflinePathStatus.UNTRUSTED_ANCHOR
            PKIXReason.NAME_CHAINING -> OfflinePathStatus.MISORDERED_PATH
            PKIXReason.INVALID_KEY_USAGE,
            PKIXReason.INVALID_POLICY,
            PKIXReason.NOT_CA_CERT,
            PKIXReason.PATH_TOO_LONG,
            PKIXReason.INVALID_NAME,
            PKIXReason.UNRECOGNIZED_CRIT_EXT -> OfflinePathStatus.INVALID_CONSTRAINTS
            CertPathValidatorException.BasicReason.EXPIRED ->
                OfflinePathStatus.EXPIRED_AT_CALLER_DATE
            CertPathValidatorException.BasicReason.NOT_YET_VALID ->
                OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE
            CertPathValidatorException.BasicReason.INVALID_SIGNATURE ->
                OfflinePathStatus.INVALID_SIGNATURE
            CertPathValidatorException.BasicReason.ALGORITHM_CONSTRAINED ->
                OfflinePathStatus.UNSUPPORTED_ALGORITHM
            CertPathValidatorException.BasicReason.REVOKED,
            CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS ->
                OfflinePathStatus.UNEXPECTED_REVOCATION_CHECK
            else -> OfflinePathStatus.EXECUTION_FAILURE
        }
}

/**
 * Catch only expected platform failures. Errors, cancellation and programming defects propagate.
 */
internal inline fun platformAcceptedPath(
    operation: () -> AcceptedPathEvidence,
): Pair<OfflinePathStatus, AcceptedPathEvidence?> =
    try {
        OfflinePathStatus.PATH_ACCEPTED to operation()
    } catch (failure: PathRejection) {
        failure.status to null
    } catch (failure: CertPathValidatorException) {
        preserveFatal(failure)
        OfflinePathEngine.classify(failure) to null
    } catch (failure: CertificateException) {
        preserveFatal(failure)
        OfflinePathStatus.INVALID_CERTIFICATE to null
    } catch (failure: NoSuchAlgorithmException) {
        preserveFatal(failure)
        OfflinePathStatus.UNSUPPORTED_ALGORITHM to null
    } catch (failure: InvalidAlgorithmParameterException) {
        preserveFatal(failure)
        OfflinePathStatus.UNSUPPORTED_CONFIGURATION to null
    } catch (failure: InvalidParameterSpecException) {
        preserveFatal(failure)
        OfflinePathStatus.UNSUPPORTED_CONFIGURATION to null
    } catch (failure: InvalidKeySpecException) {
        preserveFatal(failure)
        OfflinePathStatus.DISALLOWED_KEY to null
    } catch (failure: ProviderException) {
        preserveFatal(failure)
        OfflinePathStatus.EXECUTION_FAILURE to null
    }
