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
import kotlinxmlsigner.internal.fiscal.EsocialS1000Document
import kotlinxmlsigner.internal.fiscal.NfeWireForm
import kotlinxmlsigner.internal.fiscal.esocialS1000Payload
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
 * Offline signing and pinned-certificate integrity for one standalone eSocial S-1000 S-1.3
 * employer-app inclusion with a numeric or uppercase alphanumeric CNPJ base. The signature covers
 * the whole event document using the empty URI, RSA-SHA256 and inclusive C14N 1.0.
 *
 * Certificate authority, taxpayer eligibility, full schema/business validation, batch processing
 * and submission are separate.
 */
public class EsocialS1000Signatures(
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
            esocialBoundary {
                val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
                EsocialS1000Document(xmlLimits, operationLimits, work)
                    .read(xml, expectedEventId, NfeWireForm.UNSIGNED)
                if (!MessageDigest.isEqual(certifiedKey(pin).encoded, credentials.public.encoded)) {
                    throw EsocialS1000Exception(EsocialS1000Rejection.KEY)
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
    ): EsocialS1000VerifiedXml {
        val pin = capture(certificate)
        return withContext(workerDispatcher) {
            val checkpoint: () -> Unit = { ensureActive() }
            esocialBoundary {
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
            throw EsocialS1000Exception(EsocialS1000Rejection.OUTPUT_LIMIT)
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
    ): EsocialS1000VerifiedXml {
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val leaf =
            EsocialS1000Document(limits, operationLimits, work)
                .read(xml, expectedEventId, NfeWireForm.SIGNED)
        if (!MessageDigest.isEqual(leaf, pin)) {
            throw EsocialS1000Exception(EsocialS1000Rejection.CERTIFICATE_MISMATCH)
        }
        val result =
            XmlSignatureVerifier(xmlLimits = limits, workerDispatcher = workerDispatcher)
                .verify(xml, key = certifiedKey(pin), requiredPayload = esocialS1000Payload)
        val payload = protectedPayload(result)
        checkpoint()
        return EsocialS1000VerifiedXml(xml, expectedEventId, payload)
    }
}

private fun protectedPayload(result: XmlSignatureVerification): XmlProtectedPayload {
    if (result is XmlSignatureRejected) {
        throw EsocialS1000Exception(EsocialS1000Rejection.SIGNATURE, result.failure)
    }
    return (result as? XmlSignatureChecked)?.payload
        ?: throw EsocialS1000Exception(EsocialS1000Rejection.INTEGRITY)
}

/** An immutable signature result owned by the verified operation. */
public class EsocialS1000VerifiedXml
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
        throw EsocialS1000Exception(EsocialS1000Rejection.CERTIFICATE)
    }
    return certificate.copyOf()
}

private fun certifiedKey(certificate: ByteArray): PublicKey =
    try {
        SigningCertificateInput.publicKey(certificate)
    } catch (_: SignatureOperationException) {
        throw EsocialS1000Exception(EsocialS1000Rejection.CERTIFICATE)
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

private inline fun <T> esocialBoundary(action: () -> T): T =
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
        throw EsocialS1000Exception(
            EsocialS1000Rejection.SIGNATURE,
            SignaturePublicMapping.failure(SignatureFailure.Shape(failure.reason)),
        )
    } catch (failure: XmlReferenceException) {
        throw EsocialS1000Exception(
            EsocialS1000Rejection.SIGNATURE,
            SignaturePublicMapping.failure(SignatureFailure.Reference(failure.reason)),
        )
    }

private fun xmlRejected(detail: XmlRejection): Nothing {
    val reason =
        if (detail == XmlRejection.OUTPUT_LIMIT) {
            EsocialS1000Rejection.OUTPUT_LIMIT
        } else {
            EsocialS1000Rejection.XML
        }
    throw EsocialS1000Exception(
        reason,
        SignaturePublicMapping.failure(SignatureFailure.Xml(detail)),
    )
}
