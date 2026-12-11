package kotlinxmlsigner.internal.opc

import java.io.File
import java.io.InputStream
import java.security.PublicKey

/** A bounded package snapshot and the signature parts linked from its origin. */
internal class OpcSignedPackage
private constructor(
    val snapshot: OpcPackageSnapshot,
    private val candidates: List<OpcPart>,
) {
    fun signatureParts(): List<OpcPart> = candidates.toList()

    /** Verifies one discovered candidate using the key explicitly supplied by the caller. */
    fun verify(
        candidate: OpcPart,
        key: PublicKey,
        checkpoint: () -> Unit = {},
    ): OpcManifestDigestResult {
        checkpoint()
        if (candidate !in candidates) throw OpcSignatureException(OpcSignatureRejection.PART)
        return OpcSignatureVerifier.verify(
            snapshot = snapshot,
            signaturePart = candidate,
            key = key,
            checkpoint = checkpoint,
        )
    }

    /** Produces a receipt that can supply raw bytes only for authenticated whole-part entries. */
    fun verifyForConsumption(
        candidate: OpcPart,
        key: PublicKey,
        checkpoint: () -> Unit = {},
    ): OpcVerifiedPackageContent {
        val manifest = verify(candidate, key, checkpoint)
        return OpcVerifiedPackageContent(snapshot, manifest, checkpoint)
    }

    companion object {
        fun read(
            file: File,
            limits: OpcPackageLimits = OpcPackageLimits(),
            checkpoint: () -> Unit = {},
        ): OpcSignedPackage = discover(OpcPackageReader.read(file, limits, checkpoint), checkpoint)

        fun readStream(
            openInput: () -> InputStream,
            scratchDirectory: File,
            limits: OpcPackageLimits = OpcPackageLimits(),
            checkpoint: () -> Unit = {},
        ): OpcSignedPackage =
            readWithInput(
                withInput = { consume -> openInput().use(consume) },
                scratchDirectory = scratchDirectory,
                limits = limits,
                checkpoint = checkpoint,
            )

        fun readWithInput(
            withInput: ((InputStream) -> Unit) -> Unit,
            scratchDirectory: File,
            limits: OpcPackageLimits,
            checkpoint: () -> Unit,
        ): OpcSignedPackage =
            discover(
                OpcStreamAdmission.readWithInput(
                    withInput = withInput,
                    scratchDirectory = scratchDirectory,
                    limits = limits,
                    checkpoint = checkpoint,
                ),
                checkpoint,
            )

        private fun discover(
            snapshot: OpcPackageSnapshot,
            checkpoint: () -> Unit,
        ): OpcSignedPackage =
            OpcSignedPackage(snapshot, OpcSignatureDiscovery.discover(snapshot, checkpoint))
    }
}

/**
 * An integrity receipt from outer-signature and manifest verification of the same snapshot.
 *
 * Relationship and canonical XML transforms authenticate their output, so the original bytes of
 * those parts are never exposed by this receipt.
 */
internal class OpcVerifiedPackageContent(
    snapshot: OpcPackageSnapshot,
    private val manifest: OpcManifestDigestResult,
    checkpoint: () -> Unit,
) {
    private val wholeParts = buildMap {
        for (reference in manifest.checkedReferences()) {
            checkpoint()
            if (reference.scope == OpcReferenceScope.WHOLE_PART) {
                val part = checkNotNull(snapshot.find(reference.partName))
                put(reference.partName, part)
            }
        }
    }

    fun checkedReferences(): List<OpcCheckedReference> = manifest.checkedReferences()

    fun unreferencedParts(): List<String> = manifest.unreferencedParts()

    /** Copies bytes by the exact name in [checkedReferences], with no filesystem access. */
    fun copyWholePart(partName: String): ByteArray? = wholeParts[partName]?.copyContent()
}
