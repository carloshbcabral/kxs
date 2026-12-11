package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xades.XadesProfileInspectionResult
import kotlinxmlsigner.internal.xades.XadesUnsignedScope
import kotlinxmlsigner.internal.xades.XadesVerificationRequest
import kotlinxmlsigner.internal.xades.XadesWorkerResult

/** Owns the worker dispatch and detaches public inputs before verification. */
internal class XadesVerificationDispatch(
    private val options: SignatureVerificationOptions,
    private val workerDispatcher: CoroutineDispatcher,
) {
    suspend operator fun <T> invoke(
        borrowed: XadesVerificationRequest,
        issue: (XadesWorkerResult) -> T,
    ): T {
        currentCoroutineContext().ensureActive()
        if (borrowed.certificateDer.size > SigningCertificateInput.MAXIMUM_BYTES) {
            val oversized =
                rejected(
                    profile = borrowed.profile,
                    scope = borrowed.unsignedScope,
                    failure = SignatureFailure.Shape(SignatureRejection.VALUE_LIMIT),
                    certificateAdmission = XmlXadesCertificateAdmission.REJECTED,
                )
            return withContext(workerDispatcher) { issue(oversized) }
        }
        val request = borrowed.copy(certificateDer = borrowed.certificateDer.copyOf())
        return withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            val verified =
                verifyOnWorker(
                    request = request,
                    options = options,
                    workerDispatcher = workerDispatcher,
                    checkpoint = { context.ensureActive() },
                )
            context.ensureActive()
            val issued = issue(verified)
            context.ensureActive()
            issued
        }
    }
}

private suspend fun verifyOnWorker(
    request: XadesVerificationRequest,
    options: SignatureVerificationOptions,
    workerDispatcher: CoroutineDispatcher,
    checkpoint: () -> Unit,
): XadesWorkerResult {
    checkpoint()
    val profile = request.profile
    val certificate =
        try {
            SigningCertificateInput.identity(request.certificateDer)
        } catch (failure: SignatureOperationException) {
            checkpoint()
            return rejected(
                profile = profile,
                scope = request.unsignedScope,
                failure = SignatureFailure.Shape(failure.reason),
                certificateAdmission = XmlXadesCertificateAdmission.REJECTED,
            )
        }
    val result =
        try {
            SignatureVerificationOperation(options, workerDispatcher, checkpoint)
                .verifyXades(request, certificate)
        } catch (failure: XmlProcessingException) {
            rejected(profile, request.unsignedScope, SignatureFailure.Xml(failure.reason))
        } catch (failure: XmlReferenceException) {
            rejected(profile, request.unsignedScope, SignatureFailure.Reference(failure.reason))
        } catch (failure: SignatureOperationException) {
            rejected(profile, request.unsignedScope, SignatureFailure.Shape(failure.reason))
        } catch (failure: CanonicalProjectionException) {
            rejected(
                profile,
                request.unsignedScope,
                SignatureFailure.Projection(failure.reason),
            )
        }
    checkpoint()
    return result
}

private fun rejected(
    profile: XmlXadesProfile,
    scope: XadesUnsignedScope,
    failure: SignatureFailure,
    certificateAdmission: XmlXadesCertificateAdmission =
        XmlXadesCertificateAdmission.PLATFORM_ACCEPTED_EXACT_BYTES,
): XadesWorkerResult =
    XadesWorkerResult(
        scope = scope,
        checks =
            XadesVerificationChecks(
                signature = XmlSignatureCheckState.NOT_EVALUATED,
                integrity = XmlSignatureCheckState.NOT_EVALUATED,
                references = emptyList(),
                coverage = XmlPayloadCoverage(XmlPayloadCoverageState.NOT_EVALUATED, null, null),
                certificateAdmission = certificateAdmission,
            ),
        inspection =
            XadesProfileInspectionResult(
                XmlXadesProfileAssessment(profile, XmlXadesProfileStatus.NOT_ASSESSED),
            ),
        failure = SignaturePublicMapping.failure(failure),
    )
