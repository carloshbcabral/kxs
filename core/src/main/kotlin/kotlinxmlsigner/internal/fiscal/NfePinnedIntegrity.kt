package kotlinxmlsigner.internal.fiscal

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.elementAtPath

internal enum class NfeIntegrityRejection {
    CERTIFICATE_MISMATCH,
    CERTIFICATE_FORMAT,
    KEY_PARAMETERS,
    TARGET_BINDING,
    DIGEST_MISMATCH,
    SIGNATURE_MISMATCH,
    PROVIDER_FAILURE,
}

internal class NfeIntegrityException(val reason: NfeIntegrityRejection) :
    IllegalArgumentException("NF-e integrity rejected: ${reason.name}.")

/**
 * Integrity with an explicit certificate pin. Certificate status and fiscal policy are separate.
 */
internal object NfePinnedIntegrity {
    fun verify(
        xml: String,
        invoice: NfeInvoiceIdentity,
        pinnedCertificate: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget =
        verifyAll(
                pinnedCertificate = pinnedCertificate,
                limits = limits,
                checkpoint = checkpoint,
            ) {
                listOf(
                    NfeDocumentReader.read(
                        xml = xml,
                        form = NfeWireForm.SIGNED,
                        invoice = invoice,
                        limits = limits,
                        checkpoint = checkpoint,
                    ),
                )
            }
            .single()

    fun verify(
        xml: String,
        request: NfeFiscalRequest,
        pinnedCertificate: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): XmlSameDocumentReferenceTarget =
        verifyAll(
                pinnedCertificate = pinnedCertificate,
                limits = limits,
                checkpoint = checkpoint,
            ) {
                listOf(
                    request.read(
                        xml = xml,
                        form = NfeWireForm.SIGNED,
                        limits = limits,
                        checkpoint = checkpoint,
                    ),
                )
            }
            .single()

    fun verify(
        xml: String,
        batch: NfeCancellationBatch,
        pinnedCertificate: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): List<XmlSameDocumentReferenceTarget> =
        verifyAll(
            pinnedCertificate = pinnedCertificate,
            limits = limits,
            checkpoint = checkpoint,
        ) {
            batch.read(
                xml = xml,
                form = NfeWireForm.SIGNED,
                limits = limits,
                checkpoint = checkpoint,
            )
        }

    fun verifyAll(
        pinnedCertificate: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        read: () -> List<NfeDocumentAdmission>,
    ): List<XmlSameDocumentReferenceTarget> {
        checkpoint()
        if (
            pinnedCertificate.isEmpty() ||
                pinnedCertificate.size > SigningCertificateInput.MAXIMUM_BYTES
        ) {
            reject(NfeIntegrityRejection.CERTIFICATE_FORMAT)
        }
        val pin = pinnedCertificate.copyOf()
        val admissions = read()
        val document = admissions.first().document
        val signatures = admissions.map { admitted ->
            checkpoint()
            checkNotNull(admitted.signature).also { signature ->
                if (!signature.matchesCertificate(pin)) {
                    reject(NfeIntegrityRejection.CERTIFICATE_MISMATCH)
                }
            }
        }
        val key = parseKey(pin)
        val bits = key.modulus.bitLength()
        val expectedWidth = fiscalRsaSignatureWidth(bits)
        if (
            bits !in fiscalRsaKeySizes || signatures.any { it.signatureValue.size != expectedWidth }
        ) {
            reject(NfeIntegrityRejection.KEY_PARAMETERS)
        }
        val targets = admissions.map { it.target }
        requireIndexedTargets(
            document = document,
            targets = targets,
            limits = limits,
            checkpoint = checkpoint,
        )
        for ((index, admitted) in admissions.withIndex()) {
            checkpoint()
            val payload =
                canonicalFiscalSubtree(
                    document = admitted.document,
                    path = admitted.target.location.elementPath,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            val signedInfo =
                canonicalFiscalSubtree(
                    document = admitted.document,
                    path = checkNotNull(admitted.signaturePath) + 0,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            verifyBytes(
                payload = payload,
                signedInfo = signedInfo,
                signature = signatures[index],
                key = key,
                checkpoint = checkpoint,
            )
        }
        return targets
    }

    fun requireIndexedTargets(
        document: XmlDocument,
        targets: List<XmlSameDocumentReferenceTarget>,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ) {
        val referenceLimits = XmlReferenceLimits()
        val work = XmlSelectionWork(referenceLimits, checkpoint)
        val policy =
            XmlIdPolicy(
                registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                isXmlIdProcessing = false,
                limits = referenceLimits,
                checkpoint = checkpoint,
            )
        val snapshot =
            XmlSnapshot.fromDocument(
                document = document,
                idPolicy = policy,
                limits = limits,
                work = work,
            )
        for (target in targets) {
            checkpoint()
            val key =
                snapshot.findId(target.referenceUri.removePrefix("#"))
                    ?: reject(NfeIntegrityRejection.TARGET_BINDING)
            if (key != snapshot.elementAtPath(target.location.elementPath, checkpoint)) {
                reject(NfeIntegrityRejection.TARGET_BINDING)
            }
        }
    }

    private fun parseKey(encoded: ByteArray): RSAPublicKey {
        val parsed =
            try {
                SigningCertificateInput.publicKey(encoded)
            } catch (_: SignatureOperationException) {
                reject(NfeIntegrityRejection.CERTIFICATE_FORMAT)
            }
        return parsed as? RSAPublicKey ?: reject(NfeIntegrityRejection.KEY_PARAMETERS)
    }

    private fun verifyBytes(
        payload: ByteArray,
        signedInfo: ByteArray,
        signature: NfeSignatureDescription,
        key: RSAPublicKey,
        checkpoint: () -> Unit,
    ) {
        val digest = platform { MessageDigest.getInstance("SHA-1").digest(payload) }
        if (!MessageDigest.isEqual(digest, signature.expectedDigest)) {
            reject(NfeIntegrityRejection.DIGEST_MISMATCH)
        }
        checkpoint()
        val isValid = platform {
            Signature.getInstance("SHA1withRSA").run {
                initVerify(key)
                update(signedInfo)
                verify(signature.signatureValue)
            }
        }
        checkpoint()
        if (!isValid) reject(NfeIntegrityRejection.SIGNATURE_MISMATCH)
    }

    private inline fun <T> platform(action: () -> T): T =
        try {
            action()
        } catch (_: GeneralSecurityException) {
            reject(NfeIntegrityRejection.PROVIDER_FAILURE)
        }

    private fun reject(reason: NfeIntegrityRejection): Nothing = throw NfeIntegrityException(reason)
}
