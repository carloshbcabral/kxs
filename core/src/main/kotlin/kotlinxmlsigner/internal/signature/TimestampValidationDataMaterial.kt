package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.collections.snapshotList

/** Operation-owned bytes from one adjacent XAdES validation-data container. */
internal class TimestampValidationDataMaterial(
    private val certificates: List<ByteArray>,
    private val crls: List<ByteArray>,
    private val ocspResponses: List<ByteArray>,
) {
    fun copyCertificates(): List<ByteArray> = snapshotList(certificates.map { it.copyOf() })

    fun copyCrls(): List<ByteArray> = snapshotList(crls.map { it.copyOf() })

    fun copyOcspResponses(): List<ByteArray> = snapshotList(ocspResponses.map { it.copyOf() })
}
