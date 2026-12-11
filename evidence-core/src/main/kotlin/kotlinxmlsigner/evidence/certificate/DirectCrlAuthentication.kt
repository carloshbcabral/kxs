package kotlinxmlsigner.evidence.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import java.io.ByteArrayInputStream
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.evidence.timestamp.response.ResponseWireGuard
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.TimestampStructureLimits
import kotlinxmlsigner.evidence.timestamp.response.responseSecurity

internal const val DIRECT_CRL_BYTES: Int = 131_072

/** Signed direct CRL bytes and issuer validity. Applicability is evaluated separately. */
internal data class AuthenticatedDirectCrl(
    val payload: DirectCrlPayload,
    val issuerCertificate: X509Certificate,
    val issuerValidity: CertificateValidity,
)

internal sealed interface DirectCrlPayload {
    data class Platform(val crl: X509CRL) : DirectCrlPayload

    data class WithoutNextUpdate(val data: DirectCrlData) : DirectCrlPayload
}

/** Authenticates a complete direct CRL against the caller-selected issuer certificate. */
internal object DirectCrlAuthentication {
    private const val CRL_FIELDS: Int = 3
    private const val SHA256_WITH_RSA: String = "1.2.840.113549.1.1.11"
    private val limits = TimestampStructureLimits()

    fun read(
        crlDer: ByteArray,
        issuerDer: ByteArray,
        checkpoint: () -> Unit,
    ): AuthenticatedDirectCrl {
        checkpoint()
        if (crlDer.size > DIRECT_CRL_BYTES || issuerDer.size > CERTIFICATE_BYTES) {
            rejectPath(OfflinePathStatus.INPUT_LIMIT)
        }
        val signed = signedList(crlDer, checkpoint)
        val issuerNative =
            NativePathCertificateReader.read(issuerDer, isAnchor = true, checkpoint = checkpoint)
        val factory = platformCertificate { CertificateFactory.getInstance("X.509") }
        val issuer = platformCertificate {
            factory.generateCertificate(ByteArrayInputStream(issuerDer))
        }
        if (issuer !is X509Certificate) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        val withoutNextUpdate = DirectCrlDataReader.readWithoutNextUpdate(signed.tbs, checkpoint)
        val list =
            if (withoutNextUpdate == null) {
                platformCertificate { factory.generateCRL(ByteArrayInputStream(crlDer)) }
                    as? X509CRL ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            } else {
                null
            }
        checkIssuer(
            issuer = issuer,
            encoded = issuerDer,
            native = issuerNative,
            checkpoint = checkpoint,
        )
        val payload =
            if (list == null) {
                verifyWithoutNextUpdate(signed = signed, issuer = issuer, checkpoint = checkpoint)
                DirectCrlPayload.WithoutNextUpdate(checkNotNull(withoutNextUpdate))
            } else {
                checkScope(list, issuer)
                checkEncoding(list = list, bytes = crlDer, signed = signed.tbs)
                checkpoint()
                nativePath(OfflinePathStatus.INVALID_SIGNATURE) {
                    responseSecurity(TimestampResponseRejection.INVALID_SIGNATURE) {
                        list.verify(issuer.publicKey)
                    }
                }
                checkpoint()
                DirectCrlPayload.Platform(list)
            }
        return AuthenticatedDirectCrl(
            payload = payload,
            issuerCertificate = issuer,
            issuerValidity = issuerNative.validity,
        )
    }

    private fun verifyWithoutNextUpdate(
        signed: SignedDirectCrl,
        issuer: X509Certificate,
        checkpoint: () -> Unit,
    ) {
        val fields = NativePathValues.sequence(signed.tbs)
        val algorithm = NativePathValues.sequence(fields[signed.algorithmIndex])
        val oid = NativePathValues.oid(algorithm.first(), OfflinePathStatus.INVALID_CERTIFICATE)
        if (oid != SHA256_WITH_RSA || issuer.publicKey !is RSAPublicKey) {
            rejectPath(OfflinePathStatus.UNSUPPORTED_ALGORITHM)
        }
        val name = fields[signed.algorithmIndex + 1]
        val issuerRdns = NativePathValues.sequence(name)
        if (signed.algorithmIndex != 0) {
            if (issuerRdns.isEmpty()) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
            for (rdn in issuerRdns) {
                checkpoint()
                if (rdn.tag != Asn1Element.Tag.SET || rdn.asStructure().children.isEmpty()) {
                    rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
                }
            }
        }
        val principal = nativePath { X500Principal(name.derEncoded) }
        if (principal != issuer.subjectX500Principal) {
            rejectPath(OfflinePathStatus.UNRESOLVED_ISSUER)
        }
        checkpoint()
        val isVerified =
            nativePath(OfflinePathStatus.INVALID_SIGNATURE) {
                responseSecurity(TimestampResponseRejection.INVALID_SIGNATURE) {
                    Signature.getInstance("SHA256withRSA").run {
                        initVerify(issuer.publicKey)
                        update(signed.tbs.derEncoded)
                        verify(signed.signature)
                    }
                }
            }
        checkpoint()
        if (!isVerified) rejectPath(OfflinePathStatus.INVALID_SIGNATURE)
    }

    private data class SignedDirectCrl(
        val tbs: Asn1Element,
        val signature: ByteArray,
        val algorithmIndex: Int,
    )

    private fun signedList(bytes: ByteArray, checkpoint: () -> Unit): SignedDirectCrl = nativePath {
        val root = Asn1Element.parse(bytes, limit = bytes.size.toLong())
        ResponseWireGuard.check(root, limits, checkpoint)
        if (!root.derEncoded.contentEquals(bytes)) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
        val fields = NativePathValues.sequence(root)
        if (fields.size != CRL_FIELDS) rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        val signed = NativePathValues.sequence(fields.first())
        val hasVersion = signed.firstOrNull()?.tag == Asn1Element.Tag.INT
        val algorithmIndex = if (hasVersion) 1 else 0
        val algorithm =
            signed.getOrNull(algorithmIndex) ?: rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        CertificateSignaturePolicy.check(inner = algorithm, outer = fields[1], isAnchor = false)
        val signature = fields.last().asPrimitive().asAsn1BitString()
        if (signature.numPaddingBits != 0.toByte() || signature.bitCarryingBytes.isEmpty()) {
            rejectPath(OfflinePathStatus.INVALID_SIGNATURE)
        }
        SignedDirectCrl(
            tbs = fields.first(),
            signature = signature.bitCarryingBytes,
            algorithmIndex = algorithmIndex,
        )
    }

    private fun checkIssuer(
        issuer: X509Certificate,
        encoded: ByteArray,
        native: NativePathCertificate,
        checkpoint: () -> Unit,
    ) {
        val hasCrlSigningUsage =
            permitsDirectCrlIssuerUsage(version = issuer.version, keyUsage = issuer.keyUsage)
        if (
            !hasCrlSigningUsage ||
                issuer.basicConstraints < 0 ||
                !issuer.encoded.contentEquals(encoded)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CONSTRAINTS)
        }
        CertificatePublicKeyPolicy.agreement(native.key, issuer.publicKey, checkpoint)
        NativeCertificateValidity.agreement(native.validity, issuer)
    }

    private fun checkScope(list: X509CRL, issuer: X509Certificate) {
        if (list.issuerX500Principal != issuer.subjectX500Principal) {
            rejectPath(OfflinePathStatus.UNRESOLVED_ISSUER)
        }
        if (
            list.version !in 1..2 ||
                list.hasUnsupportedCriticalExtension() ||
                DirectCrlExtensions.excludedListOids.any { list.getExtensionValue(it) != null }
        ) {
            rejectPath(OfflinePathStatus.UNSUPPORTED_CONFIGURATION)
        }
        if (list.sigAlgOID != SHA256_WITH_RSA || issuer.publicKey !is RSAPublicKey) {
            rejectPath(OfflinePathStatus.UNSUPPORTED_ALGORITHM)
        }
    }

    private fun checkEncoding(list: X509CRL, bytes: ByteArray, signed: Asn1Element) {
        if (
            !list.encoded.contentEquals(bytes) || !list.tbsCertList.contentEquals(signed.derEncoded)
        ) {
            rejectPath(OfflinePathStatus.INVALID_CERTIFICATE)
        }
    }

    private inline fun <T> platformCertificate(operation: () -> T): T = nativePath {
        responseSecurity(TimestampResponseRejection.INVALID_RESPONSE, operation)
    }
}
