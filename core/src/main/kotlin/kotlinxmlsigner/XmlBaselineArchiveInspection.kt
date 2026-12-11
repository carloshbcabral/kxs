package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial

/**
 * Baseline signed prerequisites and implicit archive input observations on one selected snapshot.
 *
 * [archiveTimestamps] carries evidence inputs, including canonical octets of the application
 * reference. Treat them as sensitive. Application admission uses a separate result contract.
 */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlBaselineArchiveInspection
internal constructor(
    /** Signed Baseline B-B prerequisites and coverage of the exact required payload. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
    /** Ordered archive inputs for separate token authentication and evidence assessment. */
    public val archiveTimestamps: XmlBaselineArchiveTimestamps,
)

/** One direct Baseline archive property and its independently assessable inputs. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlBaselineArchiveTimestamp
internal constructor(
    /** Optional Id of this archive property in the selected XML. */
    public val propertyId: String?,
    private val material: SignatureTimestampMaterial,
    coveredUnsignedProperties: List<XmlExpandedName>,
) {
    /** Ordered expanded names of the preceding direct unsigned properties used for this archive. */
    public val coveredUnsignedProperties: List<XmlExpandedName> =
        snapshotList(coveredUnsignedProperties)

    /** Effective archive canonicalization algorithm. */
    public val canonicalizationAlgorithm: String
        get() = material.method.uri

    /** Effective exclusive prefix list, or null for inclusive algorithms. */
    public val inclusiveNamespacePrefixes: Set<String>?
        get() = material.method.inclusivePrefixes

    /** Adjacent unsigned validation candidates for this container. */
    public val validationData: XmlTimestampValidationData? =
        material.validationData?.let(::XmlTimestampValidationData)

    /** Returns a detached copy of the archive input, including transformed data and evidence. */
    public fun copyCanonicalInput(): ByteArray = material.copyCanonicalInput()

    /** Returns detached encapsulated token candidates in source order. */
    public fun copyTokens(): List<ByteArray> = material.copyTokens()
}

/** Observation of the selected signature's direct, same-parent archive properties. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public sealed interface XmlBaselineArchiveTimestamps {
    /** Signed prerequisites or required payload coverage prevented capture. */
    public data object NotExamined : XmlBaselineArchiveTimestamps

    /** The selected signature contains no admitted archive property. */
    public data object Absent : XmlBaselineArchiveTimestamps

    /** All supported direct archive properties in document order. */
    public class Captured internal constructor(stamps: List<XmlBaselineArchiveTimestamp>) :
        XmlBaselineArchiveTimestamps {
        /** Archive inputs whose tokens require separate authentication. */
        public val stamps: List<XmlBaselineArchiveTimestamp> = snapshotList(stamps)
    }

    /** The capture did not produce a complete archive input sequence. */
    @Suppress("UseDataClass")
    public class NotCaptured
    internal constructor(
        /** Processing category for the capture failure. */
        public val disposition: XmlXadesTimestampDisposition,
        /** Diagnostic identifying the failed archive condition. */
        public val reasonCode: String,
    ) : XmlBaselineArchiveTimestamps
}
