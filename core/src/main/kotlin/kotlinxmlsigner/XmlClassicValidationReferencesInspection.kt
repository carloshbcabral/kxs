package kotlinxmlsigner

import java.math.BigInteger
import java.time.Instant
import javax.security.auth.x500.X500Principal
import kotlin.time.toJavaInstant
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.CertificateReference
import kotlinxmlsigner.internal.signature.ClassicValidationReferenceParser
import kotlinxmlsigner.internal.signature.ClassicValidationReferences
import kotlinxmlsigner.internal.signature.CrlReference
import kotlinxmlsigner.internal.signature.OcspReference
import kotlinxmlsigner.internal.signature.ReferenceResponder
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure
import kotlinxmlsigner.internal.xades.ProfileSemanticTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Signed prerequisites and a separate unsigned observation from the same selected source. */
// The verifier issues this result. Generated copy and component methods would widen its API.
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicValidationReferencesInspection
internal constructor(
    /** The integrity, coverage, profile and certificate checks for the selected signature. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
    /** Protected content issued when the signed checks and required payload coverage qualify. */
    public val payload: XmlProtectedPayload?,
    /** The bounded observation of the selected unsigned validation reference properties. */
    public val observation: XmlClassicValidationReferenceObservation,
    /** Direct input or its rejection from the same verified source snapshot. */
    public val directTimestamp: XmlXadesDirectTimestamp,
)

/**
 * The complete reference pair is unsigned. Its capture grants no path, status, or time assurance.
 */
@Suppress("LibraryEntitiesShouldNotBePublic")
public sealed interface XmlClassicValidationReferenceObservation {
    /** Signed prerequisites or the required payload did not qualify for capture. */
    public data object NotExamined : XmlClassicValidationReferenceObservation

    /** Neither complete reference property was present on the verified selection. */
    public data object Absent : XmlClassicValidationReferenceObservation

    /** The unsigned material was present and outside the supported capture boundary. */
    // Keep construction verifier-owned and avoid generated public copy and component methods.
    @Suppress("UseDataClass")
    public class Rejected
    internal constructor(
        /** The reason capture of the unsigned reference properties stopped. */
        public val reason: XmlClassicValidationReferenceRejection,
    ) : XmlClassicValidationReferenceObservation

    /** Snapshot of the supported certificate, CRL and OCSP references in source order. */
    public class Captured internal constructor(material: ClassicValidationReferences) :
        XmlClassicValidationReferenceObservation {
        /** The captured certificate references in source order. */
        public val certificates: List<XmlClassicCertificateReference> =
            snapshotList(material.certificates.map(::XmlClassicCertificateReference))

        /** The captured complete CRL references in source order. */
        public val crls: List<XmlClassicCrlReference> =
            snapshotList(material.crls.map(::XmlClassicCrlReference))

        /** The captured OCSP response references in source order. */
        public val ocsp: List<XmlClassicOcspReference> =
            snapshotList(material.ocsp.map(::XmlClassicOcspReference))
    }
}

/** Reasons capture of the unsigned validation reference properties could not finish. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public enum class XmlClassicValidationReferenceRejection {
    /** The selected material failed the required structure or field checks. */
    MALFORMED,
    /** The selected material used a reference form outside the supported set. */
    UNSUPPORTED,
    /** Capture exceeded an applicable input or selection budget. */
    LIMIT,
}

/** An unsigned reference containing the XML claims for a certificate. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlClassicCertificateReference
internal constructor(private val value: CertificateReference) {
    /** The certificate issuer distinguished name claimed by the XML. */
    public val issuer: X500Principal
        get() = value.issuer

    /** The certificate serial number claimed by the XML. */
    public val serial: BigInteger
        get() = value.serial

    /** Returns a detached copy of the SHA-256 digest claimed for the certificate DER. */
    public fun copySha256(): ByteArray = value.digest.copySha256()
}

/** An unsigned reference containing the XML claims for a complete CRL. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlClassicCrlReference internal constructor(private val value: CrlReference) {
    /** The claimed issuer distinguished name when the XML carries a CRL identifier. */
    public val issuer: X500Principal?
        get() = value.identifier?.issuer

    /** The claimed issue time when the XML carries a CRL identifier. */
    public val issueTime: Instant?
        get() = value.identifier?.run { issueTime.toJavaInstant() }

    /** The CRL number claimed by the XML, when present. */
    public val number: BigInteger?
        get() = value.identifier?.number

    /** Returns a detached copy of the SHA-256 digest claimed for the CRL DER. */
    public fun copySha256(): ByteArray = value.digest.copySha256()
}

/** An unsigned reference containing the XML claims for an outer OCSP response. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlClassicOcspReference internal constructor(private val value: OcspReference) {
    /** The XML claim corresponding to the OCSP responder's producedAt field. */
    public val producedAt: Instant
        get() = value.producedAt.toJavaInstant()

    /** The claimed responder distinguished name for the by-name form. */
    public val responderName: X500Principal?
        get() = (value.responder as? ReferenceResponder.ByName)?.principal

    /** Returns a detached copy of the DER responder key identifier for the by-key form. */
    public fun copyResponderKeyDer(): ByteArray? =
        (value.responder as? ReferenceResponder.ByKey)?.copyDer()

    /** The XML digest of the complete outer OCSPResponse DER. */
    public fun copySha256(): ByteArray = value.digest.copySha256()
}

internal fun captureClassicValidationRefs(
    tree: ProfileSemanticTree,
    unsigned: XmlNodeKey?,
): XmlClassicValidationReferenceObservation {
    if (unsigned == null) return XmlClassicValidationReferenceObservation.Absent
    return try {
        val captured = readClassicValidationRefs(tree, unsigned)
        if (captured == null) {
            XmlClassicValidationReferenceObservation.Absent
        } else {
            XmlClassicValidationReferenceObservation.Captured(captured)
        }
    } catch (failure: ProfileSemanticFailure) {
        val reason =
            if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                XmlClassicValidationReferenceRejection.UNSUPPORTED
            } else {
                XmlClassicValidationReferenceRejection.MALFORMED
            }
        XmlClassicValidationReferenceObservation.Rejected(reason)
    } catch (failure: SignatureOperationException) {
        XmlClassicValidationReferenceObservation.Rejected(
            failure.reason.classicReferenceRejection(),
        )
    } catch (failure: XmlReferenceException) {
        if (failure.reason != XmlReferenceRejection.SELECTION_LIMIT) throw failure
        XmlClassicValidationReferenceObservation.Rejected(
            XmlClassicValidationReferenceRejection.LIMIT,
        )
    }
}

private fun readClassicValidationRefs(
    tree: ProfileSemanticTree,
    unsigned: XmlNodeKey,
): ClassicValidationReferences? {
    tree.attributes(unsigned, setOf("Id"))
    val children =
        tree.sequence(
            unsigned,
            listOf("UnsignedSignatureProperties", "UnsignedDataObjectProperties"),
        )
    val container =
        children.firstOrNull { tree.named(it, "UnsignedSignatureProperties") } ?: return null
    tree.attributes(container, setOf("Id"))
    return ClassicValidationReferenceParser(tree.core).read(container)
}

private fun SignatureRejection.classicReferenceRejection(): XmlClassicValidationReferenceRejection =
    when (this) {
        SignatureRejection.VALUE_LIMIT -> XmlClassicValidationReferenceRejection.LIMIT
        SignatureRejection.UNSUPPORTED_PARAMETERS ->
            XmlClassicValidationReferenceRejection.UNSUPPORTED
        SignatureRejection.STRUCTURE,
        SignatureRejection.SIGNATURE_SELECTION,
        SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
        SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM,
        SignatureRejection.UNSUPPORTED_CANONICALIZATION,
        SignatureRejection.UNSUPPORTED_TRANSFORM,
        SignatureRejection.UNSUPPORTED_MANIFEST,
        SignatureRejection.MALFORMED_VALUE,
        SignatureRejection.DIGEST_ENCODING,
        SignatureRejection.SIGNATURE_ENCODING,
        SignatureRejection.REFERENCE_COUNT_LIMIT,
        SignatureRejection.TRANSFORM_COUNT_LIMIT,
        SignatureRejection.SIGNED_INFO_LIMIT,
        SignatureRejection.REFERENCE_BYTES_LIMIT,
        SignatureRejection.CANONICAL_BYTES_LIMIT,
        SignatureRejection.KEY_TYPE,
        SignatureRejection.KEY_SIZE,
        SignatureRejection.SIGNATURE_WIDTH,
        SignatureRejection.SIGNATURE_PROCESSING_FAILURE,
        SignatureRejection.ALGORITHM_UNAVAILABLE,
        SignatureRejection.KEY_UNUSABLE,
        SignatureRejection.PROVIDER_FAILURE,
        SignatureRejection.RESOURCE_BYTES_LIMIT,
        SignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT,
        SignatureRejection.RESOURCE_RESOLVER_CALL_LIMIT,
        SignatureRejection.RESOURCE_RESOLUTION_FAILURE,
        SignatureRejection.SIGNING_CERTIFICATE_MISMATCH ->
            XmlClassicValidationReferenceRejection.MALFORMED
    }
