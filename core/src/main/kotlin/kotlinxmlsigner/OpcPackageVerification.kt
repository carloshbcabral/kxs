package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.opc.OpcEmbeddedCertificate
import kotlinxmlsigner.internal.opc.OpcReferenceScope
import kotlinxmlsigner.internal.opc.OpcVerifiedPackageContent

/** Coverage of one authenticated reference in the OPC manifest. */
public enum class OpcPartCoverage {
    /** Exact expanded part bytes were authenticated. */
    WHOLE_PART,
    /** A canonical XML transform result was authenticated. */
    CANONICAL_XML,
    /** A relationship selection and canonicalization result was authenticated. */
    RELATIONSHIP_SELECTION,
}

/** A typed part name and the coverage that was authenticated for it. */
public class OpcVerifiedReference
internal constructor(
    /** Part name as stored in the verified package snapshot. */
    public val partName: String,
    /** The scope of the authenticated digest. */
    public val coverage: OpcPartCoverage,
)

/** A reason an OPC integrity check did not issue verified content. */
public enum class OpcVerificationRejection {
    /** The candidate was not discovered in the opened package instance. */
    FOREIGN_CANDIDATE,
    /** The selected signature did not have a direct KeyInfo. */
    MISSING_EMBEDDED_CERTIFICATE,
    /** KeyInfo did not contain exactly one admitted DER X.509 certificate. */
    EMBEDDED_CERTIFICATE_REJECTED,
    /** The outer signature or one of its XML signature digests did not match. */
    SIGNATURE_INTEGRITY_MISMATCH,
    /** Signature structure, transforms, or algorithms prevented verification. */
    SIGNATURE_REJECTED,
    /** A digest of a referenced part or transform result did not match. */
    PART_DIGEST_MISMATCH,
    /** The manifest could not be verified under the admitted OPC rules. */
    MANIFEST_REJECTED,
    /** Content types, relationship data, or part XML prevented verification. */
    PACKAGE_METADATA_REJECTED,
}

/** The result of verifying one OPC signature and its authenticated manifest. */
public class OpcPackageVerification
private constructor(
    /** Integrity result relative to the supplied key and admitted algorithms. */
    public val integrity: XmlSignatureCheckState,
    /** The rejection category, if verified content could not be issued. */
    public val rejection: OpcVerificationRejection?,
    /** Verified content, available only after complete integrity verification. */
    public val content: OpcVerifiedContent?,
) {
    /** Signer trust, certificate path, revocation, time, and profile were not assessed. */
    public val assessments: XmlSignatureAssessments = XmlSignatureAssessments()

    internal companion object {
        fun verified(
            content: OpcVerifiedPackageContent,
            dispatcher: CoroutineDispatcher,
            certificate: OpcEmbeddedCertificate? = null,
        ): OpcPackageVerification =
            OpcPackageVerification(
                XmlSignatureCheckState.VALID,
                null,
                OpcVerifiedContent(content, dispatcher, certificate),
            )

        fun rejected(reason: OpcVerificationRejection): OpcPackageVerification {
            val state =
                when (reason) {
                    OpcVerificationRejection.SIGNATURE_INTEGRITY_MISMATCH,
                    OpcVerificationRejection.PART_DIGEST_MISMATCH -> XmlSignatureCheckState.INVALID
                    OpcVerificationRejection.FOREIGN_CANDIDATE,
                    OpcVerificationRejection.MISSING_EMBEDDED_CERTIFICATE,
                    OpcVerificationRejection.EMBEDDED_CERTIFICATE_REJECTED,
                    OpcVerificationRejection.SIGNATURE_REJECTED,
                    OpcVerificationRejection.MANIFEST_REJECTED,
                    OpcVerificationRejection.PACKAGE_METADATA_REJECTED ->
                        XmlSignatureCheckState.NOT_EVALUATED
                }
            return OpcPackageVerification(state, reason, null)
        }
    }
}

/** Evidence and content bound to the verified package snapshot. */
public class OpcVerifiedContent
internal constructor(
    private val receipt: OpcVerifiedPackageContent,
    private val dispatcher: CoroutineDispatcher,
    certificate: OpcEmbeddedCertificate?,
) {
    private val certificateDer = certificate?.copyDer()
    private val references =
        receipt.checkedReferences().map { checked ->
            val coverage =
                when (checked.scope) {
                    OpcReferenceScope.WHOLE_PART -> OpcPartCoverage.WHOLE_PART
                    OpcReferenceScope.CANONICAL_XML -> OpcPartCoverage.CANONICAL_XML
                    OpcReferenceScope.RELATIONSHIP_SELECTION ->
                        OpcPartCoverage.RELATIONSHIP_SELECTION
                }
            OpcVerifiedReference(checked.partName, coverage)
        }

    /** Authenticated references in manifest order. */
    public fun verifiedReferences(): List<OpcVerifiedReference> = references.toList()

    /** OPC part names for which this signature's manifest contained no reference. */
    public fun unreferencedParts(): List<String> = receipt.unreferencedParts()

    /**
     * Returns an owned copy of the certificate whose public key verified this signature. Available
     * when verification used [OpcPackage.verifyEmbeddedCertificate]. The embedded certificate is
     * supplied by the document and is not a trust anchor.
     */
    public fun copySignerCertificateDer(): ByteArray? = certificateDer?.copyOf()

    /**
     * Returns caller-owned bytes for the exact [partName] of a whole-part reference. Missing,
     * unreferenced, and transformed parts return null. The source archive is never reopened.
     */
    public suspend fun copyWholePart(partName: String): ByteArray? =
        withContext(dispatcher) { receipt.copyWholePart(partName) }
}
