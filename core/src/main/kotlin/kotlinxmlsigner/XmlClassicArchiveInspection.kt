package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial

/** Archive and preceding X-L observations on one admitted signature snapshot. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicArchiveInspection
internal constructor(
    /** Earlier Classic signature, reference timestamp and validation value observations. */
    public val classicXl: XmlClassicXlInspection,
    /** Ordered archive inputs available for separate authentication. */
    public val archiveTimestamps: XmlClassicArchiveTimestamps,
)

/** One implicit v1.4.1 archive timestamp contribution in its original signature context. */
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicArchiveTimestamp
internal constructor(
    /** Optional Id of this archive property in the selected XML. */
    public val propertyId: String?,
    private val material: SignatureTimestampMaterial,
    coveredUnsignedProperties: List<XmlExpandedName>,
) {
    /**
     * Original ordered names of the direct unsigned elements preceding and covered by this stamp. A
     * property observed elsewhere in the result participates only at the applicable cutoff.
     */
    public val coveredUnsignedProperties: List<XmlExpandedName> =
        snapshotList(coveredUnsignedProperties)

    /** Effective archive canonicalization algorithm. */
    public val canonicalizationAlgorithm: String
        get() = material.method.uri

    /** Effective prefix list for exclusive canonicalization, or null for inclusive algorithms. */
    public val inclusiveNamespacePrefixes: Set<String>?
        get() = material.method.inclusivePrefixes

    /** Returns a detached copy of the ordered archive octets. */
    public fun copyCanonicalInput(): ByteArray = material.copyCanonicalInput()

    /** Returns a detached copy of the single supported encapsulated token candidate. */
    public fun copyTokenDer(): ByteArray = material.copyTokens().single()
}

/** Independent archive input capture outcome. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public sealed interface XmlClassicArchiveTimestamps {
    /** Signed prerequisites or required payload coverage prevented capture. */
    public data object NotExamined : XmlClassicArchiveTimestamps

    /** The selected signature contains no admitted archive timestamp property. */
    public data object Absent : XmlClassicArchiveTimestamps

    /** All supported direct archive timestamps in document order. */
    public class Captured internal constructor(stamps: List<XmlClassicArchiveTimestamp>) :
        XmlClassicArchiveTimestamps {
        /** Ordered archive inputs. An individual token still requires authentication. */
        public val stamps: List<XmlClassicArchiveTimestamp> = snapshotList(stamps)
    }

    /** No incomplete archive input sequence is returned. */
    @Suppress("UseDataClass")
    public class NotCaptured
    internal constructor(
        /** Processing category for the archive capture failure. */
        public val disposition: XmlXadesTimestampDisposition,
        /** Diagnostic identifying the failed archive condition. */
        public val reasonCode: String,
    ) : XmlClassicArchiveTimestamps
}
