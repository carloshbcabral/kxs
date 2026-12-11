package kotlinxmlsigner.qualification.soap.combined

import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSoapSignatureCreation
import kotlinxmlsigner.XmlSoapSignatureOptions
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier

private const val SOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
private const val SOAP12 = "http://www.w3.org/2003/05/soap-envelope"
private const val WSS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-"
private const val WSSE = "${WSS}secext-1.0.xsd"
private const val WSU = "${WSS}utility-1.0.xsd"
private const val APP = "urn:kotlinxmlsigner:synthetic:soap-application"
private const val RECIPIENT = "urn:kotlinxmlsigner:synthetic:soap-recipient"
private val order = XmlExpandedName(namespaceUri = APP, localName = "Order")
private val correlation = XmlExpandedName(namespaceUri = APP, localName = "Correlation")
private val orderedHeaders = listOf(correlation, order)

internal object SoapCreationHeadersConsumer {
    suspend fun run(assets: MatrixAssets, observe: (String) -> Unit) {
        val key =
            testKey(
                publicKey = assets.bytes("signer.spki"),
                privateKey = assets.bytes("current.pk8"),
            )
        val creator = XmlSignatureCreator()
        val verifier = XmlSoapSignatureVerifier()
        val session =
            RoundTripSession(creator = creator, verifier = verifier, key = key, observe = observe)
        for ((label, soap) in listOf("soap11" to SOAP11, "soap12" to SOAP12)) {
            checkEdition(label = label, soap = soap, session = session)
        }
        creationControls(creator, key, observe)
    }
}

private data class RoundTripSession(
    val creator: XmlSignatureCreator,
    val verifier: XmlSoapSignatureVerifier,
    val key: KeyPair,
    val observe: (String) -> Unit,
)

private suspend fun checkEdition(label: String, soap: String, session: RoundTripSession) {
    for (recipient in listOf(null, RECIPIENT)) {
        for (timestamp in listOf(false, true)) {
            val input = message(soap = soap, recipient = recipient, timestamp = timestamp)
            val options = options(recipient, timestamp)
            val signed =
                create(
                    creator = session.creator,
                    input = input,
                    key = session.key,
                    options = options,
                )
            val verified =
                session.verifier.verify(
                    xml = signed,
                    key = session.key.public,
                    requiredHeaders = orderedHeaders,
                    expectedTarget = recipient,
                    requiresTimestamp = timestamp,
                )
            checkRoundTrip(verified, soap, timestamp)
            val addressed = if (recipient == null) "default" else "explicit"
            val time = if (timestamp) "with-timestamp" else "body"
            session.observe("PASS $label $addressed $time exact ordered required headers")
            val subset =
                session.verifier.verify(
                    xml = signed,
                    key = session.key.public,
                    requiredHeaders = listOf(order),
                    expectedTarget = recipient,
                )
            check(subset.body == null && subset.timestamp == null && subset.headers.isEmpty())
            session.observe("PASS $label $addressed $time partial policy yields no payload")
        }
    }
}

private fun checkRoundTrip(result: XmlSoapSignatureVerification, soap: String, timestamp: Boolean) {
    val signature = result.verification
    val baseIndex = if (timestamp) 2 else 1
    check(signature is XmlSignatureChecked && signature.integrity == XmlSignatureCheckState.VALID)
    check(signature.references.size == baseIndex + orderedHeaders.size)
    check(signature.references.all { it.state == XmlSignatureCheckState.VALID })
    val body = checkNotNull(result.body)
    check(
        body.referenceIndex == 0 &&
            body.root.name == XmlExpandedName(namespaceUri = soap, localName = "Body"),
    )
    check(body.root.observedLocation.elementPath == listOf(1))
    check((result.timestamp != null) == timestamp)
    if (timestamp) {
        val time = checkNotNull(result.timestamp)
        check(
            time.referenceIndex == 1 &&
                time.root.name == XmlExpandedName(namespaceUri = WSU, localName = "Timestamp"),
        )
        check(time.root.observedLocation.elementPath == listOf(0, 2, 1))
    }
    check(result.headers.keys == orderedHeaders.toSet())
    val actualOrder = result.headers.getValue(order)
    val actualCorrelation = result.headers.getValue(correlation)
    check(actualOrder.root.name == order && actualOrder.referenceIndex == baseIndex + 1)
    check(actualOrder.root.observedLocation.elementPath == listOf(0, 0))
    check(
        actualCorrelation.root.name == correlation && actualCorrelation.referenceIndex == baseIndex,
    )
    check(actualCorrelation.root.observedLocation.elementPath == listOf(0, 1))
}

private suspend fun creationControls(
    creator: XmlSignatureCreator,
    key: KeyPair,
    observe: (String) -> Unit,
) {
    val source = message(soap = SOAP12, recipient = RECIPIENT, timestamp = true)
    checkRequiredNamePolicies(creator = creator, source = source, key = key, observe = observe)

    val unrelated =
        XmlSoapSignatureOptions.forRequiredHeaders(listOf(order), expectedTarget = RECIPIENT)
    val otherRecipient =
        source.replace(oldValue = "<a:Order soap:role=\"$RECIPIENT\"", newValue = "<a:Order")
    check(
        creator.createSoap(
            xml = otherRecipient,
            privateKey = key.private,
            publicKey = key.public,
            options = unrelated,
        ) is XmlSoapSignatureCreation.Rejected,
    )
    observe("PASS a header for the other recipient refuses creation")

    val limited = XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxReferences = 3))
    val required = options(RECIPIENT, timestamp = false)
    create(
        creator = limited,
        input = message(soap = SOAP12, recipient = RECIPIENT, timestamp = false),
        key = key,
        options = required,
    )
    check(
        limited.createSoap(
            xml = source,
            privateKey = key.private,
            publicKey = key.public,
            options = required,
        ) is XmlSoapSignatureCreation.Rejected,
    )
    observe("PASS overall reference budget includes the optional Timestamp")

    val borrowed = orderedHeaders.toMutableList()
    val retained = XmlSoapSignatureOptions.forRequiredHeaders(borrowed, expectedTarget = RECIPIENT)
    borrowed.clear()
    check(retained.requiredHeaders == orderedHeaders)
    create(creator = creator, input = source, key = key, options = retained)
    observe("PASS options retain the exact required name list")

    val constructor = ::XmlSoapSignatureOptions
    check(constructor(null, false, XmlSignatureAlgorithm.RSA_SHA256).requiredHeaders.isEmpty())
    observe("PASS existing constructor reference retains its source signature")
}

private fun options(recipient: String?, timestamp: Boolean): XmlSoapSignatureOptions =
    XmlSoapSignatureOptions.forRequiredHeaders(
        requiredHeaders = orderedHeaders,
        expectedTarget = recipient,
        isTimestampRequired = timestamp,
    )

private suspend fun create(
    creator: XmlSignatureCreator,
    input: String,
    key: KeyPair,
    options: XmlSoapSignatureOptions,
): String {
    val result =
        creator.createSoap(
            xml = input,
            privateKey = key.private,
            publicKey = key.public,
            options = options,
        )
    check(result is XmlSoapSignatureCreation.Created)
    return result.xml
}

private fun message(soap: String, recipient: String?, timestamp: Boolean): String {
    val attribute = if (soap == SOAP11) "actor" else "role"
    val target = if (recipient == null) "" else " soap:$attribute=\"$recipient\""
    val time =
        if (timestamp) {
            "<wsu:Timestamp wsu:Id=\"_time\"><wsu:Created>2026-11-24T13:00:00Z</wsu:Created></wsu:Timestamp>"
        } else {
            ""
        }
    return """
        <soap:Envelope xmlns:soap="$soap" xmlns:wsse="$WSSE" xmlns:wsu="$WSU" xmlns:a="$APP">
          <soap:Header>
            <a:Order$target wsu:Id="_order">private-synthetic-order</a:Order>
            <a:Correlation$target wsu:Id="_correlation">private-synthetic-correlation</a:Correlation>
            <wsse:Security$target>$time</wsse:Security>
            <a:Note$target>private-synthetic-note</a:Note>
          </soap:Header>
          <soap:Body wsu:Id="_body"><a:Request/></soap:Body>
        </soap:Envelope>
        """
        .trimIndent()
}

private fun testKey(publicKey: ByteArray, privateKey: ByteArray): KeyPair {
    val factory = KeyFactory.getInstance("RSA")
    val public = factory.generatePublic(X509EncodedKeySpec(publicKey))
    val private = factory.generatePrivate(PKCS8EncodedKeySpec(privateKey))
    return KeyPair(public, private)
}

private suspend fun checkRequiredNamePolicies(
    creator: XmlSignatureCreator,
    source: String,
    key: KeyPair,
    observe: (String) -> Unit,
) {
    val absentHeader = XmlExpandedName(namespaceUri = APP, localName = "Absent")
    val missing =
        XmlSoapSignatureOptions.forRequiredHeaders(listOf(absentHeader), expectedTarget = RECIPIENT)
    check(
        creator.createSoap(
            xml = source,
            privateKey = key.private,
            publicKey = key.public,
            options = missing,
        ) is XmlSoapSignatureCreation.Rejected,
    )
    observe("PASS required header absence refuses creation")

    val duplicate =
        XmlSoapSignatureOptions.forRequiredHeaders(listOf(order, order), expectedTarget = RECIPIENT)
    check(
        creator.createSoap(
            xml = source,
            privateKey = key.private,
            publicKey = key.public,
            options = duplicate,
        ) is XmlSoapSignatureCreation.Rejected,
    )
    observe("PASS duplicate required names refuse creation")
}
