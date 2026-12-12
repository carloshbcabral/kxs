package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal data class ResponseImprint(val algorithm: TimestampDigestAlgorithm, val digest: ByteArray)

internal data class ResponseInteger(val magnitude: ByteArray, val isNegative: Boolean)

internal data class TstOptional(
    val nonce: ResponseInteger?,
    val isOrdered: Boolean,
    val tsa: Asn1Element?,
    val extensions: List<TimestampUnassessedExtension>,
)

internal data class ParsedTstInfo(
    val policy: String,
    val imprint: ResponseImprint,
    val serial: ResponseInteger,
    val time: TimestampGenerationTime,
    val accuracy: TimestampAccuracy?,
    val optional: TstOptional,
)
