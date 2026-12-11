package kotlinxmlsigner.qualification.soap.combined

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier

private const val ROUTING = "urn:kotlinxmlsigner:synthetic:soap-routing"
private const val GATEWAY = "urn:kotlinxmlsigner:synthetic:gateway"
private const val GATEWAY_BODY_REFERENCE = 3
private const val GATEWAY_ACTION_ORDINAL = 3
private val messageId = XmlExpandedName(namespaceUri = ROUTING, localName = "MessageID")
private val action = XmlExpandedName(namespaceUri = ROUTING, localName = "Action")
private val required = listOf(messageId, action)

internal object SoapHeadersConsumer {
    suspend fun run(assets: MatrixAssets, observe: (String) -> Unit) {
        val signer = readKey(assets.bytes("signer.spki"))
        val unrelated = readKey(assets.bytes("unrelated.spki"))
        val verifier = XmlSoapSignatureVerifier()
        for (soap in listOf("soap11", "soap12")) {
            val receiverXml = assets.text("$soap-headers.xml")
            val receiver = verifier.verify(receiverXml, signer, requiredHeaders = required)
            verifyParts(receiver, gateway = false)
            observe("PASS $soap signed headers at final receiver")

            val gatewayXml = assets.text("$soap-gateway.xml")
            val gateway =
                verifier.verify(
                    xml = gatewayXml,
                    key = signer,
                    requiredHeaders = required,
                    expectedTarget = GATEWAY,
                    requiresTimestamp = true,
                )
            verifyParts(gateway, gateway = true)
            observe("PASS $soap headers selected for explicit recipient")

            checkNoParts(verifier.verify(gatewayXml, signer, requiredHeaders = required))
            observe("PASS $soap wrong receiver finds no protected parts")
            checkNoParts(verifier.verify(receiverXml, unrelated, requiredHeaders = required))
            observe("PASS $soap unrelated key finds no protected parts")
            checkNoParts(verifier.verify(receiverXml, signer, requiredHeaders = listOf(messageId)))
            observe("PASS $soap additional signature reference is rejected")
        }

        val original = assets.text("soap12-body.xml")
        checkNoParts(verifier.verify(original, signer, requiredHeaders = required))
        observe("PASS required application headers are absent")
        val xml = assets.text("soap12-headers.xml")
        checkNoParts(verifier.verify(xml, signer, requiredHeaders = listOf(messageId, messageId)))
        observe("PASS repeated caller requirement is rejected")
        val wrongName =
            XmlExpandedName(namespaceUri = "urn:other:synthetic:routing", localName = "Action")
        checkNoParts(verifier.verify(xml, signer, requiredHeaders = listOf(messageId, wrongName)))
        observe("PASS same local name in different namespace is rejected")
        val bounded =
            XmlSoapSignatureVerifier(signatureLimits = XmlSignatureLimits(maxReferences = 2))
        checkNoParts(bounded.verify(xml, signer, requiredHeaders = required))
        observe("PASS reference limit rejects complete operation")
        val noProjection =
            XmlSoapSignatureVerifier(
                receiptLimits = XmlSignatureReceiptLimits(maxReceiptEvents = 0),
            )
        checkNoParts(noProjection.verify(xml, signer, requiredHeaders = required))
        observe("PASS projection limit emits no partial group")
    }

    private suspend fun verifyParts(result: XmlSoapSignatureVerification, gateway: Boolean) {
        val signature = result.verification
        check(
            signature is XmlSignatureChecked && signature.integrity == XmlSignatureCheckState.VALID,
        )
        check(
            checkNotNull(result.body).referenceIndex == if (gateway) GATEWAY_BODY_REFERENCE else 2,
        )
        check((result.timestamp != null) == gateway)
        check(result.headers.keys == required.toSet())
        val responseId = result.headers.getValue(messageId)
        check(responseId.referenceIndex == 1 && responseId.root.name == messageId)
        check(
            responseId.root.observedLocation.elementPath ==
                if (gateway) listOf(0, 2) else listOf(0, 1),
        )
        check(
            responseId.root
                .content()
                .filterIsInstance<XmlCanonicalText>()
                .single()
                .canonicalValue == "synthetic-request",
        )
        val responseAction = result.headers.getValue(action)
        check(responseAction.referenceIndex == 0 && responseAction.root.name == action)
        check(
            responseAction.root.observedLocation.elementPath ==
                if (gateway) listOf(0, GATEWAY_ACTION_ORDINAL) else listOf(0, 2),
        )
        check(
            responseAction.root
                .content()
                .filterIsInstance<XmlCanonicalText>()
                .single()
                .canonicalValue == "synthetic-status-query",
        )
    }

    private fun checkNoParts(result: XmlSoapSignatureVerification) {
        check(result.body == null && result.timestamp == null && result.headers.isEmpty())
    }

    private fun readKey(encoded: ByteArray): PublicKey =
        KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(encoded))
}
