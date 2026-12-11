package kotlinxmlsigner

import kotlinxmlsigner.internal.opc.OpcPackageLimits as InternalOpcPackageLimits

/** Per-operation limits for reading an Open Packaging Conventions package. */
public class OpcPackageLimits(
    /** Maximum compressed archive size in bytes. */
    public val maxArchiveBytes: Long = 33_554_432,
    /** Maximum number of ZIP entries, including directories. */
    public val maxEntries: Int = 4_096,
    /** Maximum expanded size in bytes of one ZIP part. */
    public val maxPartBytes: Int = 8_388_608,
    /** Maximum total expanded bytes, including package metadata. */
    public val maxExpandedBytes: Long = 33_554_432,
) {
    internal val runtimeLimits: InternalOpcPackageLimits =
        InternalOpcPackageLimits(
            wireBytes = maxArchiveBytes,
            entries = maxEntries,
            partBytes = maxPartBytes,
            totalBytes = maxExpandedBytes,
        )
}
