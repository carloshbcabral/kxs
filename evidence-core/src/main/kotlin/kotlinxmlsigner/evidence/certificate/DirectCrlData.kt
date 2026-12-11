package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.encoding.parse
import java.math.BigInteger
import java.security.cert.X509CRL
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer

internal data class DirectCrlData(
    val thisUpdate: Instant,
    val nextUpdate: Instant?,
    val entries: Map<BigInteger, Instant>,
    val extensions: Asn1Element? = null,
)

/** Reads the update times and unique serials from the authenticated TBSCertList. */
internal object DirectCrlDataReader {
    private const val TIME_BYTES: Int = 15
    private const val SERIAL_BYTES: Int = 20
    private const val THIS_UPDATE_INDEX: Int = 2
    private const val VERSIONED_THIS_UPDATE_INDEX: Int = 3
    private const val MAXIMUM_ENTRY_FIELDS: Int = 3
    private val utcEnd = Instant.parse("2050-01-01T00:00:00Z")
    private val utcStart = Instant.parse("1950-01-01T00:00:00Z")
    private val extensionsTag = ResponseDer.context(0uL, isConstructed = true)

    // Select the chronology parser by the signed layout before a platform provider sees the input.
    fun readWithoutNextUpdate(
        value: Asn1Element,
        checkpoint: () -> Unit,
    ): DirectCrlData? {
        val fields = NativePathValues.sequence(value)
        val version = fields.firstOrNull()?.takeIf { it.tag == Asn1Element.Tag.INT }
        val issuedIndex = if (version == null) THIS_UPDATE_INDEX else VERSIONED_THIS_UPDATE_INDEX
        val firstOptionalIndex = issuedIndex + 1
        val next = fields.getOrNull(firstOptionalIndex)
        val hasScheduledUpdate = next != null && isTime(next)
        if (hasScheduledUpdate || (version != null && !isV2(version))) return null

        return nativePath {
            checkpoint()
            if (version == null && fields.lastOrNull()?.tag == extensionsTag) {
                rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
            }
            val issued = time(field(fields, issuedIndex))
            val revoked = next?.takeIf { it.tag == Asn1Element.Tag.SEQUENCE }
            val nextIndex = if (revoked == null) firstOptionalIndex else firstOptionalIndex + 1
            val mode = if (version == null) EntryExtensions.FORBIDDEN else EntryExtensions.NATIVE
            val entries = revoked?.let { entries(it, checkpoint, mode) }.orEmpty()
            extensionsAtEnd(fields, nextIndex)?.let {
                DirectCrlExtensions.checkList(it, checkpoint)
            }
            DirectCrlData(thisUpdate = issued, nextUpdate = null, entries = entries)
        }
    }

    private fun isV2(version: Asn1Element): Boolean {
        if (version.contentLengthLong != 1L) return false
        val value = NativePathValues.integer(version, OfflinePathStatus.INVALID_CERTIFICATE)
        return value.sign == Asn1Integer.Sign.POSITIVE &&
            value.magnitude.contentEquals(byteArrayOf(1))
    }

    fun read(
        crl: X509CRL,
        checkpoint: () -> Unit,
        retainsExtensions: Boolean,
    ): DirectCrlData = nativePath {
        checkpoint()
        val bytes = crl.tbsCertList
        val tree = Asn1Element.parse(bytes, limit = bytes.size.toLong())
        val fields = NativePathValues.sequence(tree)
        var index =
            if (fields.firstOrNull()?.tag == Asn1Element.Tag.INT) {
                VERSIONED_THIS_UPDATE_INDEX
            } else {
                THIS_UPDATE_INDEX
            }
        val issued = time(field(fields, index++))
        val next = fields.getOrNull(index)
        val expires =
            if (next != null && isTime(next)) {
                index++
                time(next)
            } else {
                null
            }
        val revoked = fields.getOrNull(index)
        val entries =
            if (revoked?.tag == Asn1Element.Tag.SEQUENCE) {
                index++
                entries(revoked, checkpoint)
            } else {
                emptyMap()
            }
        val extensions = extensionsAtEnd(fields, index)
        DirectCrlData(
            thisUpdate = issued,
            nextUpdate = expires,
            entries = entries,
            extensions = if (retainsExtensions) extensions else null,
        )
    }

    private fun extensionsAtEnd(fields: List<Asn1Element>, index: Int): Asn1Element? {
        val extensions = fields.getOrNull(index) ?: return null
        if (fields.size != index + 1 || extensions.tag != extensionsTag) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        return extensions
    }

    fun referenceNumber(extensions: Asn1Element, checkpoint: () -> Unit): BigInteger? = nativePath {
        val extensionList =
            extensions.asStructure().children.singleOrNull()
                ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        var number: BigInteger? = null
        for (extension in NativePathValues.sequence(extensionList)) {
            checkpoint()
            val fields = NativePathValues.sequence(extension)
            val oid = NativePathValues.oid(field(fields, 0), OfflinePathStatus.INVALID_CERTIFICATE)
            if (oid == DirectCrlExtensions.NUMBER) {
                if (number != null || fields.size != 2) {
                    rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
                }
                number = DirectCrlExtensions.number(fields.last())
            }
        }
        number
    }

    private enum class EntryExtensions {
        PLATFORM,
        FORBIDDEN,
        NATIVE,
    }

    private fun entries(
        value: Asn1Element,
        checkpoint: () -> Unit,
        extensionMode: EntryExtensions = EntryExtensions.PLATFORM,
    ): Map<BigInteger, Instant> {
        val entries = mutableMapOf<BigInteger, Instant>()
        val rows = NativePathValues.sequence(value)
        if (rows.isEmpty()) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        for (row in rows) {
            checkpoint()
            val fields = NativePathValues.sequence(row)
            if (
                fields.size !in 2..MAXIMUM_ENTRY_FIELDS ||
                    fields.getOrNull(2)?.let { it.tag != Asn1Element.Tag.SEQUENCE } == true
            ) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            if (fields.size == MAXIMUM_ENTRY_FIELDS) {
                when (extensionMode) {
                    EntryExtensions.PLATFORM -> Unit
                    EntryExtensions.FORBIDDEN ->
                        rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
                    EntryExtensions.NATIVE ->
                        DirectCrlExtensions.checkEntry(fields.last(), checkpoint)
                }
            }
            val old = entries.put(serial(fields.first()), time(fields[1]))
            if (old != null) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        return entries
    }

    private fun serial(element: Asn1Element): BigInteger {
        if (element.contentLengthLong > SERIAL_BYTES) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val number = NativePathValues.integer(element, OfflinePathStatus.INVALID_CERTIFICATE)
        if (number.sign != Asn1Integer.Sign.POSITIVE || number.isZero()) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        return BigInteger(1, number.magnitude)
    }

    private fun field(fields: List<Asn1Element>, index: Int): Asn1Element =
        fields.getOrNull(index) ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)

    private fun isTime(element: Asn1Element): Boolean =
        element.tag == Asn1Element.Tag.TIME_UTC || element.tag == Asn1Element.Tag.TIME_GENERALIZED

    private fun time(element: Asn1Element): Instant {
        if (!isTime(element) || element.contentLengthLong > TIME_BYTES) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val value = Asn1Time.decodeFromTlv(element.asPrimitive(), element.tag)
        if (
            value is Asn1Time.Fractional ||
                !value.encodeToTlv().derEncoded.contentEquals(element.derEncoded)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val isUtcRequired = value.instant >= utcStart && value.instant < utcEnd
        if ((element.tag == Asn1Element.Tag.TIME_UTC) != isUtcRequired) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        return value.instant
    }
}
