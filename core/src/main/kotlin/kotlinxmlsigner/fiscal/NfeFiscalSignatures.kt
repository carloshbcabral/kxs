package kotlinxmlsigner.fiscal

import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.fiscal.NfeSigningCredentials
import kotlinxmlsigner.internal.signature.SigningCertificateInput

/**
 * Creates and verifies the supported NF-e and NFC-e fiscal signatures using the required RSA-SHA1
 * profile. Verification checks integrity under the supplied DER certificate. Certificate trust,
 * revocation, fiscal rules, and acceptance by an authority are separate application concerns. This
 * object performs no network access.
 *
 * @param xmlLimits XML and canonical output bounds. A generated document is checked again with the
 *   same XML limits before return.
 * @param workerDispatcher dispatcher borrowed for parsing and cryptographic work.
 */
public class NfeFiscalSignatures(
    private val xmlLimits: XmlLimits = XmlLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Creates a signed XML document using a caller-owned key pair and its DER certificate. Opaque
     * Android Keystore private keys can be supplied. Keep [certificate] stable through capture and
     * retain the key handles for the duration of the call. The generated XML is normalized and
     * verified before it is returned. Cancellation returns no partial XML.
     */
    public suspend fun sign(
        xml: String,
        operation: NfeOperation,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        certificate: ByteArray,
    ): String {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            fiscalFailureBoundary {
                signFiscal(
                        xml = xml,
                        operation = operation,
                        credentials =
                            NfeSigningCredentials(encoded, KeyPair(publicKey, privateKey)),
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                    )
                    .also { checkpoint() }
            }
        }
    }

    /**
     * Verifies all expected References against the exact input and the caller's DER certificate. A
     * mismatched certificate rejects the operation even if another certificate verifies it. The
     * result identifies the authenticated subtrees, including one per expected event.
     */
    public suspend fun verifyIntegrity(
        xml: String,
        operation: NfeOperation,
        certificate: ByteArray,
    ): NfeVerifiedXml {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            fiscalFailureBoundary {
                val targets =
                    verifyFiscal(
                        xml = xml,
                        operation = operation,
                        certificate = encoded,
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                    )
                checkpoint()
                NfeVerifiedXml(xml, targets)
            }
        }
    }

    private suspend fun snapshotCertificate(certificate: ByteArray): ByteArray {
        kotlinx.coroutines.currentCoroutineContext().ensureActive()
        if (certificate.isEmpty() || certificate.size > SigningCertificateInput.MAXIMUM_BYTES) {
            throw NfeFiscalException(NfeFiscalRejection.CERTIFICATE)
        }
        return certificate.copyOf()
    }
}
