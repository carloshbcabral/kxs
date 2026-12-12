package kotlinxmlsigner.internal.soap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSoapPinnedCertificateVerification
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.VerificationOperations
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

private val soapIds =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = WSU, localName = "Id")),
    )

private data class SoapVerificationRequirements(
    val target: String?,
    val isTimestampRequired: Boolean,
    val headers: List<XmlExpandedName>,
)

internal class SoapPayloadVerification<K : Any>(
    private val options: SignatureVerificationOptions,
    private val dispatcher: CoroutineDispatcher,
    private val createCrypto: (checkpoint: () -> Unit) -> VerificationOperations<K>,
) {
    suspend fun verify(
        xml: String,
        key: K,
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): XmlSoapSignatureVerification =
        verify(
                xml = xml,
                credential = SoapVerificationCredential.Key(key),
                expectedTarget = expectedTarget,
                requiresTimestamp = requiresTimestamp,
                requiredHeaders = requiredHeaders,
            )
            .soap

    suspend fun verifyWithPinnedCertificate(
        xml: String,
        certificate: SoapCertificatePin<K>,
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): XmlSoapPinnedCertificateVerification {
        val outcome =
            verify(
                xml = xml,
                credential = SoapVerificationCredential.Pinned(certificate),
                expectedTarget = expectedTarget,
                requiresTimestamp = requiresTimestamp,
                requiredHeaders = requiredHeaders,
            )
        return XmlSoapPinnedCertificateVerification(soap = outcome.soap, token = outcome.token)
    }

    private suspend fun verify(
        xml: String,
        credential: SoapVerificationCredential<K>,
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
    ): SoapVerificationOutcome {
        currentCoroutineContext().ensureActive()
        if (
            requiredHeaders.isNotEmpty() && requiredHeaders.size >= options.signature.maxReferences
        ) {
            return rejection(SignatureFailure.Shape(SignatureRejection.REFERENCE_COUNT_LIMIT))
        }
        val requirements =
            SoapVerificationRequirements(
                expectedTarget,
                requiresTimestamp,
                requiredHeaders.toList(),
            )
        return withContext(dispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val outcome =
                try {
                    verifyMessage(
                        xml = xml,
                        credential = credential,
                        requirements = requirements,
                        checkpoint = checkpoint,
                    )
                } catch (failure: XmlProcessingException) {
                    rejection(SignatureFailure.Xml(failure.reason))
                } catch (failure: XmlReferenceException) {
                    rejection(SignatureFailure.Reference(failure.reason))
                } catch (failure: SignatureOperationException) {
                    rejection(SignatureFailure.Shape(failure.reason))
                } catch (failure: CanonicalProjectionException) {
                    rejection(SignatureFailure.Projection(failure.reason))
                } catch (failure: XmlPayloadReadException) {
                    SoapVerificationOutcome(
                        XmlSoapSignatureVerification(
                            verification =
                                XmlSignatureRejected(XmlSignatureFailure.Receipt(failure.reason)),
                            timestamp = null,
                        ),
                    )
                }
            checkpoint()
            outcome
        }
    }

    private suspend fun verifyMessage(
        xml: String,
        credential: SoapVerificationCredential<K>,
        requirements: SoapVerificationRequirements,
        checkpoint: () -> Unit,
    ): SoapVerificationOutcome {
        val expectedTarget = requirements.target
        if (
            expectedTarget != null &&
                (expectedTarget.length > options.reference.maxUriUtf8Bytes ||
                    expectedTarget.isBlank())
        ) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        val work = XmlSelectionWork(options.reference, checkpoint)
        val ids = SignatureVerificationInputs(options, work).idPolicy(soapIds)
        val snapshot =
            XmlSnapshot.prepare(xml = xml, idPolicy = ids, limits = options.xml, work = work)
        val tree = SignatureTree(snapshot, work)
        val engine =
            SignatureVerificationEngine(
                tree = tree,
                limits = options.signature,
                xmlOutputLimit = options.xml.maxOutputBytes,
                crypto = createCrypto(checkpoint),
            )
        val checked =
            SoapProfileSignature(tree, engine)
                .verify(
                    expectedTarget = expectedTarget,
                    requiresTimestamp = requirements.isTimestampRequired,
                    requiredHeaders = requirements.headers,
                    credential = credential,
                    budget = CanonicalProjectionBudget(options.projection, checkpoint),
                )
        return SoapPayloadAdmission(
                snapshot = snapshot,
                work = work,
                receipt = options.receipt,
                dispatcher = dispatcher,
            )
            .admit(checked)
    }
}

private fun rejection(failure: SignatureFailure): SoapVerificationOutcome =
    SoapVerificationOutcome(
        XmlSoapSignatureVerification(
            XmlSignatureRejected(SignaturePublicMapping.failure(failure)),
            null,
        ),
    )
