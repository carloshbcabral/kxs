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
import kotlinxmlsigner.internal.fiscal.NfeDocumentSigning
import kotlinxmlsigner.internal.fiscal.NfePinnedIntegrity
import kotlinxmlsigner.internal.fiscal.NfeSigningCredentials
import kotlinxmlsigner.internal.fiscal.NfeWireForm
import kotlinxmlsigner.internal.fiscal.NfseDpsDocumentReader
import kotlinxmlsigner.internal.signature.SigningCertificateInput

/**
 * Explicit offline compatibility for standalone National DPS 1.01, issued by the service provider
 * with a numeric CPF or CNPJ and without substitution. The wire profile uses RSA-SHA1 and a SHA-1
 * reference digest. Verification uses the caller's exact end certificate and authenticates `infDPS`
 * under the canonicalization rules. Certificate trust, taxpayer eligibility and fiscal
 * authorization are separate.
 */
public class NfseDps101FiscalSignatures(
    private val xmlLimits: XmlLimits = XmlLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Signs an unsigned XML document with the supplied key pair and DER certificate. Keep the
     * certificate stable through capture and the keys available until the call returns. The full
     * DPS Id must match its constituent fields. The private key stays in the underlying Android/JCA
     * provider.
     */
    public suspend fun sign(
        xml: String,
        expectedDpsId: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        certificate: ByteArray,
    ): String {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            nfseDpsFailureBoundary {
                NfeDocumentSigning.create(
                        credentials =
                            NfeSigningCredentials(encoded, KeyPair(publicKey, privateKey)),
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                        read = {
                            listOf(
                                NfseDpsDocumentReader.read(
                                    xml = xml,
                                    form = NfeWireForm.UNSIGNED,
                                    expectedDpsId = expectedDpsId,
                                    limits = xmlLimits,
                                    checkpoint = checkpoint,
                                ),
                            )
                        },
                        verify = { signed, pin ->
                            verifyTarget(
                                xml = signed,
                                expectedDpsId = expectedDpsId,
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
        expectedDpsId: String,
        certificate: ByteArray,
    ): NfseDpsVerifiedXml {
        val encoded = snapshotCertificate(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            nfseDpsFailureBoundary {
                val target =
                    verifyTarget(
                        xml = xml,
                        expectedDpsId = expectedDpsId,
                        certificate = encoded,
                        checkpoint = checkpoint,
                    )
                checkpoint()
                NfseDpsVerifiedXml(xml, target)
            }
        }
    }

    private fun verifyTarget(
        xml: String,
        expectedDpsId: String,
        certificate: ByteArray,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget =
        NfePinnedIntegrity.verifyAll(certificate, xmlLimits, checkpoint) {
                listOf(
                    NfseDpsDocumentReader.read(
                        xml = xml,
                        form = NfeWireForm.SIGNED,
                        expectedDpsId = expectedDpsId,
                        limits = xmlLimits,
                        checkpoint = checkpoint,
                    ),
                )
            }
            .single()

    private suspend fun snapshotCertificate(certificate: ByteArray): ByteArray {
        currentCoroutineContext().ensureActive()
        if (certificate.isEmpty() || certificate.size > SigningCertificateInput.MAXIMUM_BYTES) {
            throw NfseDpsFiscalException(NfseDpsFiscalRejection.CERTIFICATE)
        }
        return certificate.copyOf()
    }
}

/** The exact verified XML and the location of its authenticated information element. */
public class NfseDpsVerifiedXml
internal constructor(
    /** The exact XML string used for verification. */
    public val xml: String,
    /** The authenticated information element within the original XML. */
    public val target: XmlSameDocumentReferenceTarget,
)
