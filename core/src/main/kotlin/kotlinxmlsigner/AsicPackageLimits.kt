package kotlinxmlsigner

import kotlinxmlsigner.internal.asic.AsicPackageLimits as RuntimePackageLimits
import kotlinxmlsigner.internal.asic.AsicVerificationLimits as RuntimeVerificationLimits

/** Resource limits applied while opening an ASiC archive. */
public class AsicPackageLimits(
    /** Maximum archive size in bytes. */
    public val maxArchiveBytes: Long = 33_554_432,
    /** Maximum number of ZIP entries, including directories. */
    public val maxEntries: Int = 4_096,
    /** Maximum expanded size in bytes of one entry. */
    public val maxPartBytes: Int = 8_388_608,
    /** Maximum total expanded bytes, including signature and metadata entries. */
    public val maxExpandedBytes: Long = 33_554_432,
) {
    internal val runtime: RuntimePackageLimits =
        RuntimePackageLimits(
            wireBytes = maxArchiveBytes,
            entries = maxEntries,
            partBytes = maxPartBytes,
            totalBytes = maxExpandedBytes,
        )
}

/** Aggregate limits applied to one ASiC verification call. */
public class AsicPackageVerificationLimits(
    /** Maximum number of discovered signatures and caller-supplied key assignments. */
    public val maxSignatures: Int = 32,
    /** Maximum total number of expanded member bytes sent to raw digest verification. */
    public val maxMemberDigestBytes: Long = 67_108_864,
) {
    internal val runtime: RuntimeVerificationLimits =
        RuntimeVerificationLimits(
            maxAuthenticatedBytes = maxMemberDigestBytes,
            maxSignatures = maxSignatures,
        )
}
