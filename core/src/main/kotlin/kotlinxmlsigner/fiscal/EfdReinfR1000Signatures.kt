package kotlinxmlsigner.fiscal

import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.creation.EnvelopedCreationEngine
import kotlinxmlsigner.internal.fiscal.EfdReinfR1000Document
import kotlinxmlsigner.internal.fiscal.NfeWireForm
import kotlinxmlsigner.internal.fiscal.efdReinfR1000Payload
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping

private const val DECLARATION = """<?xml version="1.0" encoding="UTF-8"?>"""
private val operationLimits = SignatureOperationLimits(maxReferences = 1)

/**
 * Offline signing and pinned-certificate integrity for one standalone EFD-Reinf R-1000 v2_01_02
 * contributor-registration inclusion. The signature covers the whole event document using the empty
 * URI, RSA-SHA256 and inclusive C14N 1.0.
 *
 * Certificate trust, registrant authority, full schema/business validation, batch processing and
 * submission are separate.
 */
public class EfdReinfR1000Signatures(
    private val xmlLimits: XmlLimits = XmlLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /** Signs the exact event identity using a caller-owned key pair and stable leaf DER bytes. */
    public suspend fun sign(
        xml: String,
        expectedEventId: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        certificate: ByteArray,
    ): String {
        val pin = capture(certificate)
        val credentials = KeyPair(publicKey, privateKey)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            reinfBoundary {
                val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
                EfdReinfR1000Document(xmlLimits, operationLimits, work)
                    .read(xml, expectedEventId, NfeWireForm.UNSIGNED)
                if (!MessageDigest.isEqual(certifiedKey(pin).encoded, credentials.public.encoded)) {
                    throw EfdReinfR1000Exception(EfdReinfR1000Rejection.KEY)
                }
                val signed =
                    DECLARATION +
                        create(xml = xml, keys = credentials, certificate = pin, work = work)
                verifySigned(
                    xml = signed,
                    expectedEventId = expectedEventId,
                    pin = pin,
                    limits = xmlLimits.withLimits(input = xmlLimits.maxOutputBytes),
                    checkpoint = checkpoint,
                )
                signed
            }
        }
    }

    /** Verifies the immutable input and returns the authenticated event projection. */
    public suspend fun verifyIntegrity(
        xml: String,
        expectedEventId: String,
        certificate: ByteArray,
    ): EfdReinfR1000VerifiedXml {
        val pin = capture(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            reinfBoundary {
                verifySigned(
                    xml = xml,
                    expectedEventId = expectedEventId,
                    pin = pin,
                    limits = xmlLimits,
                    checkpoint = checkpoint,
                )
            }
        }
    }

    private fun create(
        xml: String,
        keys: KeyPair,
        certificate: ByteArray,
        work: XmlSelectionWork,
    ): String {
        if (xmlLimits.maxOutputBytes <= DECLARATION.length) {
            throw EfdReinfR1000Exception(EfdReinfR1000Rejection.OUTPUT_LIMIT)
        }
        return EnvelopedCreationEngine(
                xmlLimits =
                    xmlLimits.withLimits(output = xmlLimits.maxOutputBytes - DECLARATION.length),
                operationLimits = operationLimits,
                rsaPolicy = SignatureRsaPolicy(),
                idPolicy = XmlIdPolicy(isXmlIdProcessing = false),
                work = work,
                signatureMethod = SignatureMethod.RSA_SHA256,
            )
            .createWithLeafCertificate(xml, keys, certificate)
    }

    private suspend fun verifySigned(
        xml: String,
        expectedEventId: String,
        pin: ByteArray,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): EfdReinfR1000VerifiedXml {
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val leaf =
            EfdReinfR1000Document(limits, operationLimits, work)
                .read(xml, expectedEventId, NfeWireForm.SIGNED)
        if (!MessageDigest.isEqual(leaf, pin)) {
            throw EfdReinfR1000Exception(EfdReinfR1000Rejection.CERTIFICATE_MISMATCH)
        }
        val result =
            XmlSignatureVerifier(xmlLimits = limits, workerDispatcher = workerDispatcher)
                .verify(xml, key = certifiedKey(pin), requiredPayload = efdReinfR1000Payload)
        val payload = protectedPayload(result)
        checkpoint()
        return EfdReinfR1000VerifiedXml(xml, expectedEventId, payload)
    }
}

private fun protectedPayload(result: XmlSignatureVerification): XmlProtectedPayload {
    if (result is XmlSignatureRejected) {
        throw EfdReinfR1000Exception(EfdReinfR1000Rejection.SIGNATURE, result.failure)
    }
    return (result as? XmlSignatureChecked)?.payload
        ?: throw EfdReinfR1000Exception(EfdReinfR1000Rejection.INTEGRITY)
}

/** An immutable signature result owned by the verified operation. */
public class EfdReinfR1000VerifiedXml
internal constructor(
    /** Original signed XML. Use the protected payload for authenticated application data. */
    public val xml: String,
    /** Exact expected event ID checked against the authenticated payload. */
    public val eventId: String,
    /** Bounded projection of the whole event under the verified signature coverage rules. */
    public val payload: XmlProtectedPayload,
)

private suspend fun capture(certificate: ByteArray): ByteArray {
    currentCoroutineContext().ensureActive()
    if (certificate.isEmpty() || certificate.size > SigningCertificateInput.MAXIMUM_BYTES) {
        throw EfdReinfR1000Exception(EfdReinfR1000Rejection.CERTIFICATE)
    }
    return certificate.copyOf()
}

private fun certifiedKey(certificate: ByteArray): PublicKey =
    try {
        SigningCertificateInput.publicKey(certificate)
    } catch (_: SignatureOperationException) {
        throw EfdReinfR1000Exception(EfdReinfR1000Rejection.CERTIFICATE)
    }

private fun XmlLimits.withLimits(
    input: Int = maxInputBytes,
    output: Int = maxOutputBytes,
): XmlLimits =
    XmlLimits(
        maxInputBytes = input,
        maxOutputBytes = output,
        maxDepth = maxDepth,
        maxNodes = maxNodes,
        maxAttributesPerElement = maxAttributesPerElement,
        maxNamespacesPerElement = maxNamespacesPerElement,
        maxTextCharacters = maxTextCharacters,
    )

private inline fun <T> reinfBoundary(action: () -> T): T =
    try {
        action()
    } catch (_: CanonicalOutputLimitExceeded) {
        xmlRejected(XmlRejection.OUTPUT_LIMIT)
    } catch (_: InvalidXmlCharacter) {
        xmlRejected(XmlRejection.INVALID_CHARACTER)
    } catch (_: InvalidUnicodeSequence) {
        xmlRejected(XmlRejection.INVALID_CHARACTER)
    } catch (failure: XmlProcessingException) {
        xmlRejected(failure.reason)
    } catch (failure: SignatureOperationException) {
        throw EfdReinfR1000Exception(
            EfdReinfR1000Rejection.SIGNATURE,
            SignaturePublicMapping.failure(SignatureFailure.Shape(failure.reason)),
        )
    } catch (failure: XmlReferenceException) {
        throw EfdReinfR1000Exception(
            EfdReinfR1000Rejection.SIGNATURE,
            SignaturePublicMapping.failure(SignatureFailure.Reference(failure.reason)),
        )
    }

private fun xmlRejected(detail: XmlRejection): Nothing {
    val reason =
        if (detail == XmlRejection.OUTPUT_LIMIT) {
            EfdReinfR1000Rejection.OUTPUT_LIMIT
        } else {
            EfdReinfR1000Rejection.XML
        }
    throw EfdReinfR1000Exception(
        reason,
        SignaturePublicMapping.failure(SignatureFailure.Xml(detail)),
    )
}
