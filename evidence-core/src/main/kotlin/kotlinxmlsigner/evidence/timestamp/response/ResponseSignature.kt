package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Integer
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

internal object ResponseSignature {
    private const val RSA_MINIMUM: Int = 2048
    private const val RSA_MAXIMUM: Int = 8192
    private const val RSA_EXPONENT_BITS: Int = 32
    private const val EC_MINIMUM: Int = 256
    private val rsaAlgorithms =
        mapOf(
            "1.2.840.113549.1.1.11" to TimestampDigestAlgorithm.SHA_256,
            "1.2.840.113549.1.1.12" to TimestampDigestAlgorithm.SHA_384,
            "1.2.840.113549.1.1.13" to TimestampDigestAlgorithm.SHA_512,
        )
    private val ecAlgorithms =
        mapOf(
            "1.2.840.10045.4.3.2" to TimestampDigestAlgorithm.SHA_256,
            "1.2.840.10045.4.3.3" to TimestampDigestAlgorithm.SHA_384,
            "1.2.840.10045.4.3.4" to TimestampDigestAlgorithm.SHA_512,
        )
    private val namedCurves = setOf("1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35")

    fun verify(
        signer: CmsSigner,
        attributes: ParsedAttributes,
        candidate: CertificateCandidate,
        operation: ResponseOperation,
    ) {
        val algorithm = signer.signatureAlgorithm
        if (algorithm.oid == PSS_OID) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        val jcaName = name(algorithm, signer.digest)
        checkKey(candidate, algorithm, operation)
        if (algorithm.oid in ecAlgorithms) {
            ecdsaSignature(signer.signature, operation)
        }
        operation.checkpoint()
        val verifier =
            responseSecurity(TimestampResponseRejection.UNSUPPORTED_ALGORITHM) {
                Signature.getInstance(jcaName)
            }
        responseSecurity(TimestampResponseRejection.DISALLOWED_KEY) {
            verifier.initVerify(candidate.certificate.publicKey)
        }
        val isValid =
            responseNative(TimestampResponseRejection.INVALID_SIGNATURE) {
                responseSecurity(TimestampResponseRejection.INVALID_SIGNATURE) {
                    // Signature performs the selected hash itself: supply the complete native SET
                    // encoding.
                    verifier.update(attributes.signatureInput)
                    verifier.verify(signer.signature)
                }
            }
        operation.checkpoint()
        if (!isValid) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNATURE)
        }
    }

    private fun name(identifier: AlgorithmIdentifier, digest: TimestampDigestAlgorithm): String {
        val expected = rsaAlgorithms[identifier.oid] ?: ecAlgorithms[identifier.oid]
        if (identifier.oid != RSA_OID && expected == null) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        if (expected != null && expected != digest) {
            rejectResponse(TimestampResponseRejection.ALGORITHM_MISMATCH)
        }
        val hash = ResponseAlgorithms.digestName(digest).replace(oldValue = "-", newValue = "")
        return if (identifier.oid in ecAlgorithms) {
            if (identifier.parameters != null) {
                rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
            }
            hash + "withECDSA"
        } else {
            ResponseAlgorithms.nullOrAbsent(identifier)
            hash + "withRSA"
        }
    }

    private fun checkKey(
        candidate: CertificateCandidate,
        signature: AlgorithmIdentifier,
        operation: ResponseOperation,
    ) {
        val spki = ResponseDer.sequence(candidate.subjectPublicKeyInfo)
        if (spki.size != 2) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        val identifier = ResponseAlgorithms.identifier(spki.first())
        val key = candidate.certificate.publicKey
        if (signature.oid in ecAlgorithms) {
            if (key !is ECPublicKey || identifier.oid != EC_KEY_OID) {
                rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
            }
            checkEc(key, identifier)
        } else {
            if (key !is RSAPublicKey || identifier.oid != RSA_OID) {
                rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
            }
            checkRsa(key)
            ResponseAlgorithms.nullOrAbsent(identifier)
            ResponseRsaKey.check(spki.last(), key, operation)
        }
    }

    private fun checkEc(key: ECPublicKey, identifier: AlgorithmIdentifier) {
        val parameters = key.params ?: rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        if (parameters.curve.field.fieldSize < EC_MINIMUM) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        val curve =
            identifier.parameters ?: rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        if (curve.tag != Asn1Element.Tag.OID || ResponseDer.oid(curve) !in namedCurves) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
    }

    private fun checkRsa(key: RSAPublicKey) {
        if (key.modulus.signum() <= 0 || key.publicExponent.signum() <= 0) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        if (key.modulus.bitLength() !in RSA_MINIMUM..RSA_MAXIMUM) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
        if (
            key.publicExponent.bitLength() !in 2..RSA_EXPONENT_BITS ||
                !key.publicExponent.testBit(0)
        ) {
            rejectResponse(TimestampResponseRejection.DISALLOWED_KEY)
        }
    }

    private fun ecdsaSignature(bytes: ByteArray, operation: ResponseOperation) {
        val fields =
            ResponseDer.sequence(
                ResponseDer.parse(
                    bytes = bytes,
                    limits = operation.limits,
                    checkpoint = operation.checkpoint,
                    budget = operation.budget,
                ),
            )
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNATURE)
        }
        for (field in fields) {
            val value = ResponseDer.integer(field)
            if (value.sign != Asn1Integer.Sign.POSITIVE || value.isZero()) {
                rejectResponse(TimestampResponseRejection.INVALID_SIGNATURE)
            }
        }
    }
}
