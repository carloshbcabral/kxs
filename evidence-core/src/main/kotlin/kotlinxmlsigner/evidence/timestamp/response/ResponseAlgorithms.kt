package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.readNull
import at.asitplus.awesn1.toIntOrNull
import java.security.MessageDigest
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal const val SIGNED_DATA_OID: String = "1.2.840.113549.1.7.2"
internal const val TST_INFO_OID: String = "1.2.840.113549.1.9.16.1.4"
internal const val RSA_OID: String = "1.2.840.113549.1.1.1"
internal const val EC_KEY_OID: String = "1.2.840.10045.2.1"
internal const val PSS_OID: String = "1.2.840.113549.1.1.10"

internal object ResponseAlgorithms {
    fun identifier(element: Asn1Element): AlgorithmIdentifier =
        fields(ResponseDer.sequence(element))

    fun fields(children: List<Asn1Element>): AlgorithmIdentifier {
        if (children.isEmpty() || children.size > 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return AlgorithmIdentifier(ResponseDer.oid(children.first()), children.getOrNull(1))
    }

    fun digest(element: Asn1Element): TimestampDigestAlgorithm = digest(identifier(element))

    fun digest(identifier: AlgorithmIdentifier): TimestampDigestAlgorithm {
        nullOrAbsent(identifier)
        return TimestampDigestAlgorithm.entries.firstOrNull { it.oid == identifier.oid }
            ?: rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
    }

    fun nullOrAbsent(identifier: AlgorithmIdentifier) {
        identifier.parameters?.let { parameter ->
            responseNative(TimestampResponseRejection.UNSUPPORTED_ALGORITHM) {
                parameter.asPrimitive().readNull()
            }
        }
    }

    fun hash(algorithm: TimestampDigestAlgorithm, bytes: ByteArray): ByteArray =
        responseSecurity(TimestampResponseRejection.UNSUPPORTED_ALGORITHM) {
            MessageDigest.getInstance(digestName(algorithm)).digest(bytes)
        }

    fun digestName(algorithm: TimestampDigestAlgorithm): String =
        when (algorithm) {
            TimestampDigestAlgorithm.SHA_256 -> "SHA-256"
            TimestampDigestAlgorithm.SHA_384 -> "SHA-384"
            TimestampDigestAlgorithm.SHA_512 -> "SHA-512"
        }

    fun version(element: Asn1Element, expected: Int) {
        if (ResponseDer.integer(element).toIntOrNull() != expected) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_VERSION)
        }
    }
}
