package kotlinxmlsigner

import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.soap.JcaSoapCertificatePin
import kotlinxmlsigner.internal.soap.jcaSoapVerification

/**
 * Verifies the signed Body, optional Timestamp and required application headers of a SOAP message.
 */
public class XmlSoapSignatureVerifier(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    receiptLimits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val operation =
        jcaSoapVerification(
            options =
                SignatureVerificationOptions(
                    xml = xmlLimits,
                    reference = referenceLimits,
                    signature = signatureLimits,
                    receipt = receiptLimits,
                    rsa = rsaPolicy,
                ),
            dispatcher = workerDispatcher,
        )

    /**
     * Verifies complete same-document coverage of the SOAP Body and any direct Timestamp in the
     * selected Security header. An omitted [expectedTarget] selects the final receiver. Resolve
     * [key] independently of the XML according to the application's authentication policy.
     *
     * Consume only the protected parts. The caller owns certificate trust, freshness, replay state,
     * and processing of other headers and tokens. This profile admits explicit exclusive
     * canonicalization of the Body and Timestamp references.
     */
    public suspend fun verify(
        xml: String,
        key: PublicKey,
        expectedTarget: String? = null,
        requiresTimestamp: Boolean = false,
    ): XmlSoapSignatureVerification =
        verify(
            xml = xml,
            key = key,
            requiredHeaders = emptyList(),
            expectedTarget = expectedTarget,
            requiresTimestamp = requiresTimestamp,
        )

    /**
     * Requires each named application header exactly once for [expectedTarget], with an exact
     * same-document signature reference to the whole header block. An omitted target selects the
     * final receiver. Supply [key] from a trusted source and consume the returned protected parts.
     */
    public suspend fun verify(
        xml: String,
        key: PublicKey,
        requiredHeaders: List<XmlExpandedName>,
        expectedTarget: String? = null,
        requiresTimestamp: Boolean = false,
    ): XmlSoapSignatureVerification =
        operation.verify(
            xml = xml,
            key = key,
            expectedTarget = expectedTarget,
            requiresTimestamp = requiresTimestamp,
            requiredHeaders = requiredHeaders,
        )

    /**
     * Checks [expectedCertificate] against the local X.509v3 token named by the signature. Supply
     * the exact certificate already authorized by your application for this message. The whole
     * token must be signed alongside the Body, any Timestamp in the selected Security header, and
     * [requiredHeaders]. An omitted [expectedTarget] selects the final receiver.
     *
     * The application owns certificate policy, clock and replay state. Certificate discovery and
     * path validation are outside this operation.
     */
    public suspend fun verifyWithPinnedCertificate(
        xml: String,
        expectedCertificate: X509Certificate,
        requiredHeaders: List<XmlExpandedName> = emptyList(),
        expectedTarget: String? = null,
        requiresTimestamp: Boolean = false,
    ): XmlSoapPinnedCertificateVerification =
        operation.verifyWithPinnedCertificate(
            xml = xml,
            certificate = JcaSoapCertificatePin(expectedCertificate),
            expectedTarget = expectedTarget,
            requiresTimestamp = requiresTimestamp,
            requiredHeaders = requiredHeaders,
        )
}
