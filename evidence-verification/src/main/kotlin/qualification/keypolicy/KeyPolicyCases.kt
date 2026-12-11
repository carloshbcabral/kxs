package qualification.keypolicy

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import java.math.BigInteger
import java.security.KeyFactory
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.evidence.certificate.CertificatePublicKeyPolicy
import kotlinxmlsigner.evidence.certificate.NativeEcPathKey
import kotlinxmlsigner.evidence.certificate.NativeRsaPathKey
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus
import kotlinxmlsigner.evidence.certificate.PathRejection
import qualification.evidence.EvidenceObservations

internal val status = OfflinePathStatus.DISALLOWED_KEY

/**
 * Exercises the packaged policy with public-only synthetic fixture inputs and platform decoders.
 */
internal fun EvidenceObservations.verifyKeyPolicy(
    der: ByteArray,
    firstEc: ByteArray,
    secondEc: ByteArray,
) {
    val rsa = certificateKey(der)
    val ec = ecKey(firstEc)
    val otherEc = ecKey(secondEc)
    verifyNativeValues()
    verifyEnvelope(rsa, ec)
    verifyRsaBounds(rsa)
    verifyAgreement(rsa, ec, otherEc)
}

private fun certificateKey(der: ByteArray): RSAPublicKey =
    der.inputStream().use { certificateStream ->
        val certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(certificateStream)
        check(certificate is X509Certificate)
        val key = certificate.publicKey
        check(key is RSAPublicKey)
        key
    }

private fun ecKey(der: ByteArray): ECPublicKey {
    val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
    check(key is ECPublicKey)
    return key
}

private fun EvidenceObservations.verifyAgreement(
    rsa: RSAPublicKey,
    ec: ECPublicKey,
    otherEc: ECPublicKey,
) {
    val rsaModel = NativeRsaPathKey(modulus = rsa.modulus, exponent = rsa.publicExponent)
    val ecModel = read(Asn1Element.parse(ec.encoded))
    check(ecModel is NativeEcPathKey)
    observed("K27-rsa-agreement") { CertificatePublicKeyPolicy.agreement(rsaModel, rsa) {} }
    observed("K28-rsa-key-type-disagreement") {
        rejects { CertificatePublicKeyPolicy.agreement(rsaModel, ec) {} }
    }
    observed("K29-rsa-modulus-disagreement") {
        rejects {
            CertificatePublicKeyPolicy.agreement(
                rsaModel.copy(modulus = rsa.modulus + BigInteger.TWO),
                rsa,
            ) {}
        }
    }
    observed("K30-rsa-exponent-disagreement") {
        rejects {
            CertificatePublicKeyPolicy.agreement(
                rsaModel.copy(exponent = rsa.publicExponent + BigInteger.TWO),
                rsa,
            ) {}
        }
    }
    observed("K31-ec-agreement") { CertificatePublicKeyPolicy.agreement(ecModel, ec) {} }
    observed("K32-ec-key-type-disagreement") {
        rejects { CertificatePublicKeyPolicy.agreement(ecModel, rsa) {} }
    }
    observed("K33-ec-point-disagreement") {
        rejects { CertificatePublicKeyPolicy.agreement(ecModel, otherEc) {} }
    }
    observed("K34-ec-missing-provider-parameters") {
        rejects { CertificatePublicKeyPolicy.agreement(ecModel, withParameters(ec, null)) {} }
    }
    observed("K35-ec-domain-cofactor-disagreement") {
        val p = ec.params
        val mismatched = ECParameterSpec(p.curve, p.generator, p.order, p.cofactor + 1)
        rejects { CertificatePublicKeyPolicy.agreement(ecModel, withParameters(ec, mismatched)) {} }
    }
}

private fun withParameters(key: ECPublicKey, parameters: ECParameterSpec?): ECPublicKey =
    object : ECPublicKey by key {
        override fun getParams(): ECParameterSpec? = parameters
    }

internal fun read(element: Asn1Element) = CertificatePublicKeyPolicy.read(element) {}

internal inline fun rejects(operation: () -> Unit) {
    val failure = runCatching(operation).exceptionOrNull()
    check(failure is PathRejection && failure.status == status)
}
