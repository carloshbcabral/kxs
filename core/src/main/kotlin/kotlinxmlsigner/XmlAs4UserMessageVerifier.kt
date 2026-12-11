package kotlinxmlsigner

import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected
import kotlinxmlsigner.internal.as4.AS4_MESSAGING
import kotlinxmlsigner.internal.as4.As4MessageRejection
import kotlinxmlsigner.internal.as4.SOAP_12_BODY
import kotlinxmlsigner.internal.as4.inspectAs4UserMessage

/** Verifies the signed SOAP 1.2 Messaging and Body parts for a bounded ebMS UserMessage profile. */
public class XmlAs4UserMessageVerifier(
    private val soapVerifier: XmlSoapSignatureVerifier = XmlSoapSignatureVerifier(),
) {
    /**
     * Supply the trusted key and any SOAP target from local policy. The underlying SOAP verifier
     * admits exact same-document references to the entire Messaging and Body elements by wsu:Id.
     * The application owns signer authorization, replay and freshness checks, message and receipt
     * correlation, and the processing of any independently authenticated payload resources.
     */
    public suspend fun verify(
        xml: String,
        key: PublicKey,
        expectedTarget: String? = null,
    ): XmlAs4UserMessageVerification =
        inspect(
            soapVerifier.verify(
                xml = xml,
                key = key,
                requiredHeaders = listOf(AS4_MESSAGING),
                expectedTarget = expectedTarget,
            ),
        )

    /**
     * Verify the same bounded UserMessage profile using the exact [expectedCertificate] already
     * authorized by the receiver. Requires whole signed coverage of the matching X.509v3 token in
     * the selected SOAP Security header, together with the Body and the Messaging header.
     * Certificate authorization, path validation, and replay remain receiver responsibilities.
     */
    public suspend fun verifyWithPinnedCertificate(
        xml: String,
        expectedCertificate: X509Certificate,
        expectedTarget: String? = null,
    ): XmlAs4UserMessageVerification {
        val pinned =
            soapVerifier.verifyWithPinnedCertificate(
                xml = xml,
                expectedCertificate = expectedCertificate,
                requiredHeaders = listOf(AS4_MESSAGING),
                expectedTarget = expectedTarget,
            )
        return if (pinned.token == null) {
            Rejected.SOAP_AUTHENTICATION
        } else {
            inspect(pinned.soap)
        }
    }
}

private suspend fun inspect(soap: XmlSoapSignatureVerification): XmlAs4UserMessageVerification {
    val body = soap.body
    val messaging = soap.headers[AS4_MESSAGING]
    return when {
        body == null || messaging == null -> Rejected.SOAP_AUTHENTICATION
        body.root.name != SOAP_12_BODY -> Rejected.SOAP_VERSION
        else ->
            try {
                inspectAs4UserMessage(messaging, body)
            } catch (failure: As4MessageRejection) {
                failure.reason
            } catch (_: XmlPayloadReadException) {
                Rejected.PAYLOAD_READ_LIMIT
            }
    }
}
