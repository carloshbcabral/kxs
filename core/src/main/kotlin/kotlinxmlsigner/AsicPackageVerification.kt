package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.asic.AsicPackageVerification as RuntimeVerification
import kotlinxmlsigner.internal.collections.snapshotList

/** Supported ASiC layout checks. XAdES level and trust assessment remain separate. */
public enum class AsicVerificationMode {
    /** Accepts the supported general ASiC-S/E envelope and data reference forms. */
    GENERAL,
    /**
     * Also checks the baseline filename, envelope, metadata presence and direct-reference layout.
     */
    BASELINE_LAYOUT,
}

/** A signature position used to look up an independently configured key. */
public class AsicSignatureLocation(
    /** Exact archive member name, with no leading slash. */
    public val documentPath: String,
    /** Zero-based ordinal among immediate signatures in that document. */
    public val signatureIndex: Int,
) {
    init {
        require(documentPath.isNotEmpty() && signatureIndex >= 0)
    }

    override fun equals(other: Any?): Boolean =
        other is AsicSignatureLocation &&
            documentPath == other.documentPath &&
            signatureIndex == other.signatureIndex

    override fun hashCode(): Int =
        LOCATION_HASH_MULTIPLIER * documentPath.hashCode() + signatureIndex
}

private const val LOCATION_HASH_MULTIPLIER = 31

/** Typed condition that prevented complete verification at the reported scope. */
public enum class AsicVerificationRejection {
    /** The caller provided no verification key for this position. */
    NO_CONFIGURED_KEY,
    /** The SignatureValue check returned a cryptographic mismatch. */
    SIGNATURE_VALUE_MISMATCH,
    /** An archive member, SignedProperties or Manifest digest did not match. */
    REFERENCE_DIGEST_MISMATCH,
    /** A declared archive member was absent. */
    MISSING_MEMBER,
    /** A data or local Reference uses unsupported syntax or transforms. */
    UNSUPPORTED_REFERENCE,
    /** The signature document envelope is valid syntax outside the admitted forms. */
    UNSUPPORTED_SIGNATURE_ENVELOPE,
    /** The archive or signature document does not satisfy the requested layout checks. */
    BASELINE_LAYOUT_REQUIRED,
    /** SignedProperties could not be associated with the selected signature. */
    SIGNED_PROPERTIES_REJECTED,
    /** The authenticated Manifest declaration was rejected. */
    MANIFEST_REJECTED,
    /** No payload outside the metadata subtree was authenticated. */
    PAYLOAD_REQUIRED,
    /** The package-scope or per-signature resource limit was exceeded. */
    RESOURCE_LIMIT,
    /** The signature document could not be parsed or admitted. */
    SIGNATURE_DOCUMENT_REJECTED,
    /** The XML signature primitive or the source reference could not be evaluated. */
    XML_SIGNATURE_REJECTED,
}

/** Result for one selected signature position, using the caller's configured public key. */
public class AsicSignatureVerification
internal constructor(
    /** Ordinal and exact document path of the signature checked. */
    public val location: AsicSignatureLocation,
    /** Signature value and Reference integrity for the admitted form. */
    public val integrity: XmlSignatureCheckState,
    /** Typed reason for a failed or unevaluated check. */
    public val rejection: AsicVerificationRejection?,
    /** Present only after complete integrity verification for the selected signature. */
    public val content: AsicVerifiedContent?,
    /** Detailed XML processing failure when the core verifier reports one. */
    public val xmlFailure: XmlSignatureFailure?,
) {
    /** Explicit unassessed trust, certificate path, revocation, time, and profile states. */
    public val assessments: XmlSignatureAssessments = XmlSignatureAssessments()
}

/** A signature document rejected before its individual signatures could be evaluated. */
public class AsicRejectedSignatureDocument
internal constructor(
    /** Exact archive path of the rejected document. */
    public val documentPath: String,
    /** The stage that stopped signature discovery. */
    public val rejection: AsicVerificationRejection,
    /** Detailed closed XML failure when available. */
    public val xmlFailure: XmlSignatureFailure?,
)

/** Verification results, in archive order, for one opened package. */
public class AsicPackageVerification
internal constructor(
    /** A failure that stopped the entire verification call before a complete result. */
    public val rejection: AsicVerificationRejection?,
    signatures: List<AsicSignatureVerification> = emptyList(),
    rejectedDocuments: List<AsicRejectedSignatureDocument> = emptyList(),
    coveredPayloads: List<String> = emptyList(),
    uncoveredPayloads: List<String> = emptyList(),
) {
    /** Results for the admitted signature positions. */
    public val signatures: List<AsicSignatureVerification> = snapshotList(signatures)

    /** Documents with a failure before signature positions could be evaluated. */
    public val rejectedDocuments: List<AsicRejectedSignatureDocument> =
        snapshotList(rejectedDocuments)

    /** Payloads authenticated by at least one successful signature in this call. */
    public val coveredPayloads: List<String> = snapshotList(coveredPayloads)

    /** Payloads without a successful signature in this call. Empty on operation rejection. */
    public val uncoveredPayloads: List<String> = snapshotList(uncoveredPayloads)
}

/** One Reference that authenticated a payload's exact expanded archive bytes. */
public class AsicVerifiedReference
internal constructor(
    /** Exact archive member name of the authenticated payload. */
    public val partName: String,
    referenceIndices: List<Int>,
) {
    /**
     * Zero-based SignedInfo Reference index, followed by a Manifest Reference index when present.
     */
    public val referenceIndices: List<Int> = snapshotList(referenceIndices)
}

/** Authenticated payloads of one signature, bound to the same owned archive snapshot. */
public class AsicVerifiedContent
internal constructor(
    references: List<AsicVerifiedReference>,
    private val receipt: RuntimeVerification,
    private val dispatcher: CoroutineDispatcher,
) {
    /** Whole-payload references in verification order. */
    public val references: List<AsicVerifiedReference> = snapshotList(references)

    private val coveredPartNames = references.mapTo(HashSet(), AsicVerifiedReference::partName)

    /**
     * Copies the exact authenticated payload [partName] on the worker dispatcher. Case variants and
     * URI aliases return null. The operation uses the opened snapshot and keeps no file handle.
     */
    public suspend fun copyWholePayload(partName: String): ByteArray? =
        withContext(dispatcher) {
            if (partName in coveredPartNames) receipt.copyAuthenticatedPayload(partName) else null
        }
}
