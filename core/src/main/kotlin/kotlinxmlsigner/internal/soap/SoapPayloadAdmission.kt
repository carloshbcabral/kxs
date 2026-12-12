package kotlinxmlsigner.internal.soap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlOwningSignatureExclusion
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadCoverage
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureAssessments
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.internal.payload.CoroutinePayloadReadWorker
import kotlinxmlsigner.internal.payload.PayloadReadContext
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signatureapi.SignaturePayloadAdmission
import kotlinxmlsigner.internal.signatureapi.SignaturePayloadAdmissionResult
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping

internal data class SoapVerificationOutcome(
    val soap: XmlSoapSignatureVerification,
    val token: XmlProtectedPayload? = null,
)

internal class SoapPayloadAdmission(
    snapshot: XmlSnapshot,
    private val work: XmlSelectionWork,
    receipt: XmlSignatureReceiptLimits,
    dispatcher: CoroutineDispatcher,
) {
    private val locationReader =
        PayloadReadContext(
            snapshot = snapshot,
            worker = CoroutinePayloadReadWorker(dispatcher),
            receiptLimits = receipt,
            commentsPolicy = XmlPayloadComments.EXCLUDE,
        )
    private val admission =
        SignaturePayloadAdmission(
            snapshot = snapshot,
            work = work,
            receiptLimits = receipt,
            workerDispatcher = dispatcher,
        )

    suspend fun admit(checked: SoapSignatureCheck): SoapVerificationOutcome {
        val targets = checked.authenticated
        val body = targets?.run { admitPart(checked.result, body) }
        val timestamp = targets?.timestamp?.let { part -> admitPart(checked.result, part) }
        val headers =
            targets?.headers.orEmpty().mapValues { (_, part) -> admitPart(checked.result, part) }
        val token = checked.authenticatedToken?.let { part -> admitPart(checked.result, part) }
        val rejection =
            (listOfNotNull(body, timestamp, token) + headers.values).firstOrNull {
                it.payload == null
            }
        val isComplete = body != null && rejection == null
        val coverage =
            rejection?.coverage
                ?: body?.coverage
                ?: XmlPayloadCoverage(XmlPayloadCoverageState.NOT_EVALUATED, null, null)
        val result = checked.result
        val soap =
            XmlSoapSignatureVerification(
                verification =
                    XmlSignatureChecked(
                        signature = SignaturePublicMapping.state(result.signatureState),
                        integrity = SignaturePublicMapping.state(result.integrityState),
                        references =
                            result.references.mapIndexed { index, reference ->
                                SignaturePublicMapping.reference(reference, index)
                            },
                        coverage = coverage,
                        payload = body?.payload.takeIf { isComplete },
                        assessments = XmlSignatureAssessments(),
                    ),
                timestamp = timestamp?.payload.takeIf { isComplete },
                headers =
                    if (isComplete) {
                        headers.mapValues { (_, admitted) -> checkNotNull(admitted.payload) }
                    } else {
                        emptyMap()
                    },
            )
        return SoapVerificationOutcome(soap = soap, token = token?.payload.takeIf { isComplete })
    }

    private suspend fun admitPart(
        result: SignatureEngineResult,
        part: SoapPart,
    ): SignaturePayloadAdmissionResult {
        val index =
            result.references.indexOfFirst { reference ->
                work.selectionVisit()
                reference.selection?.targetKey == part.node
            }
        check(index >= 0)
        val location = locationReader.read { budget -> locationReader.location(part.node, budget) }
        val requirement =
            XmlPayloadRequirement(
                location = location,
                referenceIndex = index,
                owningSignatureExclusion = XmlOwningSignatureExclusion.FORBID,
            )
        return admission.check(result, requirement, part.node)
    }
}
