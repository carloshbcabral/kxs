package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.evidence.timestamp.response.ResponseAlgorithms
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateLayout
import kotlinxmlsigner.evidence.timestamp.response.ResponseDer
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.rejectResponse
import kotlinxmlsigner.evidence.timestamp.response.responseNative
import kotlinxmlsigner.evidence.timestamp.response.responseSecurity

internal enum class OcspIssuerAuthenticationResult {
    CERTIFICATE_ID_MISMATCH,
    ISSUER_MISMATCH,
    RESPONDER_ID_MISMATCH,
    SIGNATURE_MISMATCH,
    ISSUER_SIGNATURE_MATCHED,
}

/** Authenticates the issuer's signature for the selected target before status evaluation. */
internal object OcspIssuerAuthentication {
    private const val SHA256_WITH_RSA: String = "1.2.840.113549.1.1.11"
    private const val KEY_HASH_BYTES: Int = 20
    private const val KEY_CERT_SIGN: Int = 5
    private val byName = ResponseDer.context(1uL, isConstructed = true)
    private val byKey = ResponseDer.context(2uL, isConstructed = true)

    fun authenticate(
        response: BasicOcspResponse,
        targetDer: ByteArray,
        issuerDer: ByteArray,
        checkpoint: () -> Unit,
    ): OcspIssuerAuthenticationResult {
        checkpoint()
        val isBound =
            OcspCertIdBinding.matches(
                response = response,
                targetCertificate = targetDer,
                issuerCertificate = issuerDer,
                checkpoint = checkpoint,
            )
        if (!isBound) {
            return OcspIssuerAuthenticationResult.CERTIFICATE_ID_MISMATCH
        }
        val issuer = certificate(issuerDer, isIssuer = true, checkpoint = checkpoint)
        val target = certificate(targetDer, isIssuer = false, checkpoint = checkpoint)
        val dataDer = response.copyResponseDataDer()
        return when {
            !issuedBy(target, issuer, checkpoint) -> OcspIssuerAuthenticationResult.ISSUER_MISMATCH
            !responderMatches(
                dataDer = dataDer,
                signer = issuer,
                signerDer = issuerDer,
                checkpoint = checkpoint,
            ) -> OcspIssuerAuthenticationResult.RESPONDER_ID_MISMATCH
            signatureMatches(
                response = response,
                dataDer = dataDer,
                signer = issuer,
                checkpoint = checkpoint,
            ) -> OcspIssuerAuthenticationResult.ISSUER_SIGNATURE_MATCHED
            else -> OcspIssuerAuthenticationResult.SIGNATURE_MISMATCH
        }
    }

    fun certificate(
        bytes: ByteArray,
        isIssuer: Boolean,
        checkpoint: () -> Unit,
    ): X509Certificate {
        val native =
            NativePathCertificateReader.read(bytes, isAnchor = isIssuer, checkpoint = checkpoint)
        val certificate =
            responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(bytes))
            }
        if (certificate !is X509Certificate || !certificate.encoded.contentEquals(bytes)) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        CertificatePublicKeyPolicy.agreement(native.key, certificate.publicKey, checkpoint)
        return certificate
    }

    private fun issuedBy(
        target: X509Certificate,
        issuer: X509Certificate,
        checkpoint: () -> Unit,
    ): Boolean {
        val usage = issuer.keyUsage
        val hasCertificateSigningUsage = usage == null || usage.getOrNull(KEY_CERT_SIGN) == true
        if (
            issuer.basicConstraints < 0 ||
                !hasCertificateSigningUsage ||
                target.issuerX500Principal != issuer.subjectX500Principal
        ) {
            return false
        }
        checkpoint()
        responseSecurity(TimestampResponseRejection.INVALID_RESPONSE) {
            target.verify(issuer.publicKey)
        }
        checkpoint()
        return true
    }

    fun responderMatches(
        dataDer: ByteArray,
        signer: X509Certificate,
        signerDer: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        val id = ResponseDer.sequence(parse(dataDer)).first()
        val value = id.responderValue()
        return when (id.tag) {
            byName -> responderPrincipal(value) == signer.subjectX500Principal
            byKey ->
                MessageDigest.isEqual(
                    readResponderKeyHash(value),
                    responderKeyHash(signerDer, checkpoint),
                )
            else -> rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
    }

    fun referenceResponder(id: Asn1Element): OcspReferenceResponder {
        val value = id.responderValue()
        return when (id.tag) {
            byName -> OcspReferenceResponder.ByName(responderPrincipal(value))
            byKey -> OcspReferenceResponder.ByKey(readResponderKeyHash(value).toHexString())
            else -> rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
    }

    private fun Asn1Element.responderValue(): Asn1Element =
        ResponseDer.single(ResponseDer.structure(this, tag).children)

    private fun responderPrincipal(value: Asn1Element): X500Principal {
        ResponseDer.sequence(value)
        return responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
            X500Principal(value.derEncoded)
        }
    }

    private fun readResponderKeyHash(value: Asn1Element): ByteArray {
        val hash =
            ResponseDer.octets(value, KEY_HASH_BYTES, TimestampResponseRejection.INVALID_RESPONSE)
        if (hash.size != KEY_HASH_BYTES) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        return hash
    }

    private fun responderKeyHash(signerDer: ByteArray, checkpoint: () -> Unit): ByteArray {
        val fields = ResponseDer.sequence(parse(signerDer))
        val tbs = ResponseDer.sequence(fields.first())
        val spki = ResponseCertificateLayout.subjectPublicKeyInfo(tbs, checkpoint)
        val bits =
            responseNative(TimestampResponseRejection.INVALID_DER) {
                ResponseDer.sequence(spki).last().asPrimitive().asAsn1BitString()
            }
        // RFC 6960 fixes SHA-1 for the byKey identity. This is separate from the signature suite.
        return responseSecurity(TimestampResponseRejection.UNSUPPORTED_ALGORITHM) {
            MessageDigest.getInstance("SHA-1").digest(bits.bitCarryingBytes)
        }
    }

    fun signatureMatches(
        response: BasicOcspResponse,
        dataDer: ByteArray,
        signer: X509Certificate,
        checkpoint: () -> Unit,
    ): Boolean {
        val algorithm = response.signatureAlgorithm
        if (algorithm.oid != SHA256_WITH_RSA || signer.publicKey !is RSAPublicKey) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
        }
        ResponseAlgorithms.nullOrAbsent(algorithm)
        checkpoint()
        return responseSecurity(TimestampResponseRejection.INVALID_SIGNATURE) {
                Signature.getInstance("SHA256withRSA").run {
                    initVerify(signer.publicKey)
                    update(dataDer)
                    verify(response.copySignature())
                }
            }
            .also { checkpoint() }
    }

    private fun parse(bytes: ByteArray): Asn1Element =
        responseNative(TimestampResponseRejection.INVALID_DER) {
            Asn1Element.parse(bytes, limit = bytes.size.toLong())
        }
}
