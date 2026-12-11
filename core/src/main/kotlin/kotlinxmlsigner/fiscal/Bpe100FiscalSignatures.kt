package kotlinxmlsigner.fiscal

import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.fiscal.BpeDocumentReader
import kotlinxmlsigner.internal.fiscal.NfeDocumentSigning
import kotlinxmlsigner.internal.fiscal.NfePinnedIntegrity
import kotlinxmlsigner.internal.fiscal.NfeSigningCredentials
import kotlinxmlsigner.internal.fiscal.NfeWireForm
import kotlinxmlsigner.internal.signature.SigningCertificateInput

/**
 * Signs and verifies standalone model-63 BP-e 1.00 for ordinary road passenger transport. The
 * corporate issuer may use a numeric or alphanumeric CNPJ. The fiscal wire format uses RSA-SHA1.
 * Verification uses the caller's exact end certificate and authenticates the `infBPe` element.
 * Certificate trust and fiscal authorization are separate. These operations are offline.
 */
public class Bpe100FiscalSignatures(
    private val xmlLimits: XmlLimits = XmlLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Signs an unsigned XML document with the supplied key pair and DER certificate. Keep the
     * certificate stable through capture and the keys available until the call returns. The private
     * key stays in the underlying Android/JCA provider.
     */
    public suspend fun sign(
        xml: String,
        expectedAccessKey: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        certificate: ByteArray,
    ): String {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            bpeFailureBoundary {
                NfeDocumentSigning.create(
                        credentials =
                            NfeSigningCredentials(encoded, KeyPair(publicKey, privateKey)),
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                        read = {
                            listOf(
                                BpeDocumentReader.read(
                                    xml = xml,
                                    form = NfeWireForm.UNSIGNED,
                                    expectedAccessKey = expectedAccessKey,
                                    limits = xmlLimits,
                                    checkpoint = checkpoint,
                                ),
                            )
                        },
                        verify = { signed, pin ->
                            verifyTarget(
                                xml = signed,
                                expectedAccessKey = expectedAccessKey,
                                certificate = pin,
                                checkpoint = checkpoint,
                            )
                        },
                    )
                    .also { checkpoint() }
            }
        }
    }

    /** Verifies the exact supplied XML and returns the one authenticated subtree. */
    public suspend fun verifyIntegrity(
        xml: String,
        expectedAccessKey: String,
        certificate: ByteArray,
    ): BpeVerifiedXml {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            bpeFailureBoundary {
                val target =
                    verifyTarget(
                        xml = xml,
                        expectedAccessKey = expectedAccessKey,
                        certificate = encoded,
                        checkpoint = checkpoint,
                    )
                checkpoint()
                BpeVerifiedXml(xml, target)
            }
        }
    }

    private fun verifyTarget(
        xml: String,
        expectedAccessKey: String,
        certificate: ByteArray,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget =
        NfePinnedIntegrity.verifyAll(certificate, xmlLimits, checkpoint) {
                listOf(
                    BpeDocumentReader.read(
                        xml = xml,
                        form = NfeWireForm.SIGNED,
                        expectedAccessKey = expectedAccessKey,
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                    ),
                )
            }
            .single()

    private suspend fun snapshotCertificate(certificate: ByteArray): ByteArray {
        currentCoroutineContext().ensureActive()
        if (certificate.isEmpty() || certificate.size > SigningCertificateInput.MAXIMUM_BYTES) {
            throw BpeFiscalException(BpeFiscalRejection.CERTIFICATE)
        }
        return certificate.copyOf()
    }
}

/** The exact verified XML and the location of its authenticated information element. */
public class BpeVerifiedXml
internal constructor(
    /** The exact XML string used for verification. */
    public val xml: String,
    /** Content outside this target, including any supplementary QR data, is unverified. */
    public val target: XmlSameDocumentReferenceTarget,
)
