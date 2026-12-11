package kotlinxmlsigner.internal.soap

import java.security.KeyPair
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSoapSignatureOptions
import kotlinxmlsigner.internal.creation.SameDocumentCreationEngine
import kotlinxmlsigner.internal.creation.SameDocumentCreationPlan
import kotlinxmlsigner.internal.creation.SameDocumentReferenceInput
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

private val soapIds =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = WSU, localName = "Id")),
    )

internal fun createSoapMessage(
    xml: String,
    keyPair: KeyPair,
    options: XmlSoapSignatureOptions,
    limits: SignatureVerificationOptions,
    work: XmlSelectionWork,
): String {
    if (
        options.requiredHeaders.isNotEmpty() &&
            options.requiredHeaders.size >= limits.signature.maxReferences
    ) {
        rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
    }
    val inputs = SignatureVerificationInputs(limits, work)
    return SameDocumentCreationEngine(
            xmlLimits = limits.xml,
            operationLimits = limits.signature,
            rsaPolicy = limits.rsa,
            idPolicy = inputs.idPolicy(soapIds),
            work = work,
            inputs = inputs,
        )
        .createSelected(xml = xml, keyPair = keyPair, algorithm = options.signatureAlgorithm) {
            snapshot ->
            val layout = SoapSignatureLayout(SignatureTree(snapshot, work))
            val parts =
                layout.selectUnsigned(
                    expectedTarget = options.expectedTarget,
                    requiresTimestamp = options.isTimestampRequired,
                    requiredHeaders = options.requiredHeaders,
                )
            val ordered =
                listOfNotNull(parts.body, parts.timestamp) +
                    options.requiredHeaders.map(parts.headers::getValue)
            val targets = ordered.map { part ->
                val uri = "#${part.id}"
                SameDocumentReferenceInput(
                    uri = uri,
                    key = part.node,
                    parsed = XmlReferenceSelection.describe(true, uri, work),
                )
            }
            SameDocumentCreationPlan(targets = targets, prependTo = parts.security)
        }
}
