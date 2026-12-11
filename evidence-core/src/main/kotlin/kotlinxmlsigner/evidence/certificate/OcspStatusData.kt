package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import kotlin.time.Instant
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative

internal enum class OcspCertificateStatus {
    GOOD,
    REVOKED,
    UNKNOWN,
}

internal data class OcspRevocation(val time: Instant, val reasonCode: Int?)

internal data class OcspStatusData(
    val status: OcspCertificateStatus,
    val producedAt: Instant,
    val thisUpdate: Instant,
    val nextUpdate: Instant?,
    val revocation: OcspRevocation?,
)

/** Reads time and status fields after the single status row and signature have been bound. */
internal object OcspStatusDataReader {
    private const val RESPONSE_FIELDS: Int = 3
    private const val SINGLE_FIELDS: Int = 3
    private const val SINGLE_WITH_NEXT_UPDATE: Int = 4
    private const val SECONDS_TIME_BYTES: Long = 15
    private val nextUpdateTag = ResponseDer.context(0uL, isConstructed = true)
    private val goodTag = ResponseDer.context(0uL, isConstructed = false)
    private val revokedTag = ResponseDer.context(1uL, isConstructed = true)
    private val unknownTag = ResponseDer.context(2uL, isConstructed = false)
    private val reasonTag = Asn1Element.Tag(10uL, constructed = false)
    private val reasonCodes = setOf(0, 1, 2, 3, 4, 5, 6, 8, 9, 10)

    fun read(response: BasicOcspResponse, checkpoint: () -> Unit): OcspStatusData {
        checkpoint()
        val bytes = response.copyResponseDataDer()
        val root =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                Asn1Element.parse(bytes, limit = bytes.size.toLong())
            }
        val responseFields = ResponseDer.sequence(root)
        // This slice admits the extension-free response profile.
        if (responseFields.size != RESPONSE_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val row = ResponseDer.sequence(ResponseDer.single(ResponseDer.sequence(responseFields[2])))
        if (row.size !in SINGLE_FIELDS..SINGLE_WITH_NEXT_UPDATE) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val status = certificateStatus(row[1])
        val result =
            OcspStatusData(
                status = status,
                producedAt = time(responseFields[1]),
                thisUpdate = time(row[2]),
                nextUpdate =
                    row.getOrNull(SINGLE_FIELDS)?.let { time(explicit(it, nextUpdateTag)) },
                revocation = if (status == OcspCertificateStatus.REVOKED) revoked(row[1]) else null,
            )
        checkpoint()
        return result
    }

    private fun certificateStatus(value: Asn1Element): OcspCertificateStatus =
        when (value.tag) {
            goodTag -> emptyStatus(value, OcspCertificateStatus.GOOD)
            unknownTag -> emptyStatus(value, OcspCertificateStatus.UNKNOWN)
            revokedTag -> OcspCertificateStatus.REVOKED
            else -> rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }

    private fun emptyStatus(
        value: Asn1Element,
        status: OcspCertificateStatus,
    ): OcspCertificateStatus {
        if (value.contentLengthLong != 0L) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return status
    }

    private fun revoked(value: Asn1Element): OcspRevocation {
        val fields = ResponseDer.structure(value, revokedTag).children
        if (fields.isEmpty() || fields.size > 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val reason = fields.getOrNull(1)?.let { reason(explicit(it, nextUpdateTag)) }
        return OcspRevocation(time = time(fields.first()), reasonCode = reason)
    }

    private fun reason(value: Asn1Element): Int {
        if (value.tag != reasonTag || value.contentLengthLong != 1L) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val code =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                value.asPrimitive().decodeToInt(reasonTag)
            }
        if (code !in reasonCodes) rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        return code
    }

    private fun time(value: Asn1Element): Instant {
        val tag = Asn1Element.Tag.TIME_GENERALIZED
        if (value.tag != tag || value.contentLengthLong != SECONDS_TIME_BYTES) {
            rejectResponse(TimestampResponseRejection.INVALID_TIME)
        }
        val time =
            responseNative(TimestampResponseRejection.INVALID_TIME) {
                Asn1Time.decodeFromTlv(value.asPrimitive(), tag)
            }
        if (
            time is Asn1Time.Fractional ||
                !time.encodeToTlv().derEncoded.contentEquals(value.derEncoded)
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_TIME)
        }
        return time.instant
    }

    private fun explicit(value: Asn1Element, tag: Asn1Element.Tag): Asn1Element =
        ResponseDer.single(ResponseDer.structure(value, tag).children)
}
