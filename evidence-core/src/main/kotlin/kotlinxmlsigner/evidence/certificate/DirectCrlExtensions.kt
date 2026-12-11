package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import java.math.BigInteger
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer

/** Scope checks for authenticated direct CRLs whose chronology has no next update. */
internal object DirectCrlExtensions {
    const val NUMBER: String = "2.5.29.20"
    const val CERTIFICATE_ISSUER: String = "2.5.29.29"
    private const val REASON: String = "2.5.29.21"
    private const val NUMBER_DER_MAXIMUM: Int = 22
    private const val REASON_DER_BYTES: Int = 3
    private const val UNUSED_REASON: Int = 7
    private const val REMOVE_FROM_CRL: Int = 8
    private const val MAXIMUM_REASON: Int = 10
    private const val MAXIMUM_EXTENSION_FIELDS: Int = 3
    val excludedListOids: Set<String> = setOf("2.5.29.27", "2.5.29.28", "2.5.29.46")

    fun checkList(extensions: Asn1Element, checkpoint: () -> Unit) {
        val sequence =
            extensions.asStructure().children.singleOrNull()
                ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        checkExtensions(sequence, forEntry = false, checkpoint = checkpoint)
    }

    fun checkEntry(extensions: Asn1Element, checkpoint: () -> Unit) {
        checkExtensions(extensions, forEntry = true, checkpoint = checkpoint)
    }

    private fun checkExtensions(
        sequence: Asn1Element,
        forEntry: Boolean,
        checkpoint: () -> Unit,
    ) {
        val extensions = NativePathValues.sequence(sequence)
        if (extensions.isEmpty()) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        val seen = mutableSetOf<String>()
        for (extension in extensions) {
            checkpoint()
            val fields = NativePathValues.sequence(extension)
            if (fields.size !in 2..MAXIMUM_EXTENSION_FIELDS) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            val oid = NativePathValues.oid(fields.first(), OfflinePathStatus.INVALID_CERTIFICATE)
            val value = fields.last()
            if (!seen.add(oid) || value.tag != Asn1Element.Tag.OCTET_STRING) {
                rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            }
            if (fields.size == MAXIMUM_EXTENSION_FIELDS) {
                checkCritical(fields[1])
            }
            if (forEntry) checkEntryScope(oid, value) else checkListScope(oid, value)
        }
    }

    private fun checkCritical(value: Asn1Element) {
        if (value.tag != Asn1Element.Tag.BOOL || !ResponseDer.boolean(value)) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
    }

    private fun checkListScope(oid: String, value: Asn1Element) {
        if (oid in excludedListOids) rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
        if (oid == NUMBER) {
            number(value)
        }
    }

    private fun checkEntryScope(oid: String, value: Asn1Element) {
        when (oid) {
            CERTIFICATE_ISSUER -> rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
            REASON -> checkReason(value)
        }
    }

    private fun checkReason(value: Asn1Element) {
        val octets = value.asOctetString()
        if (octets.contentLengthLong != REASON_DER_BYTES.toLong()) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val bytes = octets.content
        val reason = Asn1Element.parse(bytes, limit = REASON_DER_BYTES.toLong())
        val tag = Asn1Element.Tag.ENUM
        if (
            reason.tag != tag ||
                reason.contentLengthLong != 1L ||
                !reason.derEncoded.contentEquals(bytes)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val code = reason.asPrimitive().decodeToInt(tag)
        if (code !in 0..MAXIMUM_REASON || code == UNUSED_REASON) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        if (code == REMOVE_FROM_CRL) rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
    }

    fun number(value: Asn1Element): BigInteger {
        val octets = value.asOctetString()
        if (octets.contentLengthLong > NUMBER_DER_MAXIMUM) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val bytes = octets.content
        val element = Asn1Element.parse(bytes, limit = bytes.size.toLong())
        val number = NativePathValues.integer(element, OfflinePathStatus.INVALID_CERTIFICATE)
        if (
            !number.encodeToTlv().derEncoded.contentEquals(bytes) ||
                number.sign != Asn1Integer.Sign.POSITIVE
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        return BigInteger(1, number.magnitude)
    }
}
