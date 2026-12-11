package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import java.security.cert.X509Certificate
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

internal data class CertificateCandidate(
    val der: ByteArray,
    val certificate: X509Certificate,
    val subjectPublicKeyInfo: Asn1Element,
    val extensions: NativeCertificateExtensions,
)

internal data class AlgorithmIdentifier(val oid: String, val parameters: Asn1Element?)

internal data class EssBinding(
    val algorithm: TimestampDigestAlgorithm,
    val hash: ByteArray,
    val issuerSerial: Asn1Element?,
)

internal data class CmsSigner(
    val sid: Asn1Element,
    val digest: TimestampDigestAlgorithm,
    val attributes: Asn1Element,
    val signatureAlgorithm: AlgorithmIdentifier,
    val signature: ByteArray,
)

internal data class CmsEnvelope(
    val content: ByteArray,
    val certificates: List<ByteArray>,
    val isCertificatesPresent: Boolean,
    val signer: CmsSigner,
)
