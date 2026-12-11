package kotlinxmlsigner

import kotlinxmlsigner.internal.odf.OdfPackageLimits as InternalOdfPackageLimits

/** Per-operation limits for admitting an application-owned OpenDocument package. */
public class OdfPackageLimits(
    /** Maximum archive size in bytes. */
    public val maxArchiveBytes: Long = 33_554_432,
    /** Maximum number of ZIP entries, including directories. */
    public val maxEntries: Int = 4_096,
    /** Maximum expanded size in bytes of one ZIP member. */
    public val maxPartBytes: Int = 8_388_608,
    /** Maximum total expanded bytes, including package metadata. */
    public val maxExpandedBytes: Long = 33_554_432,
) {
    internal val runtimeLimits: InternalOdfPackageLimits =
        InternalOdfPackageLimits(
            wireBytes = maxArchiveBytes,
            entries = maxEntries,
            partBytes = maxPartBytes,
            totalBytes = maxExpandedBytes,
        )
}
