package kotlinxmlsigner.qualification.soap.policy

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.PublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSoapSignatureCreation
import kotlinxmlsigner.XmlSoapSignatureOptions
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier
import kotlinxmlsigner.XmlSoapTimestampFreshness
import kotlinxmlsigner.XmlSoapTimestampPolicy

private const val SOAP = "http://www.w3.org/2003/05/soap-envelope"
private const val WSS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-"
private const val WSSE = WSS + "secext-1.0.xsd"
private const val WSU = WSS + "utility-1.0.xsd"
private const val APP = "urn:kotlinxmlsigner:synthetic:soap-policy"
private const val CREATED = "2026-11-24T13:00:00Z"
private const val EXPIRES = "2026-11-24T13:05:00Z"
private const val MAXIMUM_AGE_MINUTES = 5L
private val observedAt = Instant.parse("2026-11-24T13:02:00Z")
private val order = XmlExpandedName(namespaceUri = APP, localName = "Order")

internal object SoapPolicyConsumer {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2)
        val key =
            readSyntheticKey(publicKey = Path.of(arguments[0]), privateKey = Path.of(arguments[1]))
        val roundTrip = SoapRoundTrip(key)

        checkOptionalTimestamp(roundTrip)
        checkOptionalCreation(roundTrip)
        checkUtcLexicalForms(roundTrip)
        checkCallerPolicyConstruction()
        checkReferenceBudget(key)
        checkTargetOptions(roundTrip, key.public)
    }
}

private fun readSyntheticKey(publicKey: Path, privateKey: Path): KeyPair {
    val factory = KeyFactory.getInstance("RSA")
    return KeyPair(
        factory.generatePublic(X509EncodedKeySpec(Files.readAllBytes(publicKey))),
        factory.generatePrivate(PKCS8EncodedKeySpec(Files.readAllBytes(privateKey))),
    )
}

private class SoapRoundTrip(private val key: KeyPair) {
    private val creator = XmlSignatureCreator()
    private val verifier = XmlSoapSignatureVerifier()

    suspend fun sign(xml: String): String {
        val created =
            creator.createSoap(xml = xml, privateKey = key.private, publicKey = key.public)
        check(created is XmlSoapSignatureCreation.Created)
        return created.xml
    }

    suspend fun verify(xml: String, timestamp: Boolean): XmlSoapSignatureVerification {
        val result = verifier.verify(xml = xml, key = key.public)
        val signature = result.verification
        check(
            signature is XmlSignatureChecked && signature.integrity == XmlSignatureCheckState.VALID,
        )
        check(signature.references.size == if (timestamp) 2 else 1)
        check(signature.references.all { it.state == XmlSignatureCheckState.VALID })
        val body = checkNotNull(result.body)
        check(body.referenceIndex == 0)
        check(body.root.name == XmlExpandedName(namespaceUri = SOAP, localName = "Body"))
        check(result.headers.isEmpty())
        if (timestamp) {
            val protected = checkNotNull(result.timestamp)
            check(protected.referenceIndex == 1)
            check(
                protected.root.name == XmlExpandedName(namespaceUri = WSU, localName = "Timestamp"),
            )
        } else {
            check(result.timestamp == null)
        }
        return result
    }
}

private suspend fun checkOptionalTimestamp(roundTrip: SoapRoundTrip) {
    roundTrip.verify(roundTrip.sign(message()), timestamp = false)
    System.out.println("PASS SPOL001")

    val created = roundTrip.verify(roundTrip.sign(message(created = CREATED)), timestamp = true)
    val body = checkNotNull(created.body)
    val fresh = freshness(requireExpiration = false).evaluate(created, observedAt)
    check(fresh is XmlSoapTimestampFreshness.Fresh)
    check(fresh.body === body && fresh.createdAt == Instant.parse(CREATED))
    check(fresh.expiresAt == null && fresh.evaluatedAt == observedAt)
    System.out.println("PASS SPOL002")

    check(
        freshness(requireExpiration = true).evaluate(created, observedAt) ==
            XmlSoapTimestampFreshness.Rejected.EXPIRATION_REQUIRED,
    )
    System.out.println("PASS SPOL003")
}

private suspend fun checkOptionalCreation(roundTrip: SoapRoundTrip) {
    val verification =
        roundTrip.verify(roundTrip.sign(message(expires = EXPIRES)), timestamp = true)
    check(
        freshness(requireExpiration = true).evaluate(verification, observedAt) ==
            XmlSoapTimestampFreshness.Rejected.CREATION_REQUIRED,
    )
    System.out.println("PASS SPOL004")
}

private suspend fun checkUtcLexicalForms(roundTrip: SoapRoundTrip) {
    val source = message(created = " 2026-11-24T13:00:00.125+00:00 ", expires = EXPIRES)
    val verification = roundTrip.verify(roundTrip.sign(source), timestamp = true)
    val fresh = freshness(requireExpiration = true).evaluate(verification, observedAt)
    check(fresh is XmlSoapTimestampFreshness.Fresh && fresh.body === verification.body)
    check(fresh.createdAt == Instant.parse("2026-11-24T13:00:00.125Z"))
    check(fresh.expiresAt == Instant.parse(EXPIRES) && fresh.evaluatedAt == observedAt)
    System.out.println("PASS SPOL005")
}

private fun checkCallerPolicyConstruction() {
    for (age in listOf(Duration.ZERO, (-1).seconds)) {
        val options = runCatching {
            XmlSoapTimestampPolicy(
                maximumAge = age,
                clockSkew = Duration.ZERO,
                isExpirationRequired = false,
            )
        }
        check(options.exceptionOrNull() is IllegalArgumentException)
    }
    System.out.println("PASS SPOL006")

    val options = runCatching {
        XmlSoapTimestampPolicy(
            maximumAge = MAXIMUM_AGE_MINUTES.minutes,
            clockSkew = (-1).nanoseconds,
            isExpirationRequired = false,
        )
    }
    check(options.exceptionOrNull() is IllegalArgumentException)
    System.out.println("PASS SPOL007")
}

private suspend fun checkReferenceBudget(key: KeyPair) {
    val creator = XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxReferences = 1))
    val result =
        creator.createSoap(
            xml = message(includeOrder = true),
            privateKey = key.private,
            publicKey = key.public,
            options = XmlSoapSignatureOptions.forRequiredHeaders(listOf(order)),
        )
    check(result is XmlSoapSignatureCreation.Rejected)
    val failure = result.failure
    check(failure is XmlSignatureFailure.Signature)
    check(failure.reason == XmlSignatureRejection.REFERENCE_COUNT_LIMIT)
    System.out.println("PASS SPOL008")
}

private suspend fun checkTargetOptions(roundTrip: SoapRoundTrip, key: PublicKey) {
    val verifier =
        XmlSoapSignatureVerifier(
            referenceLimits = XmlSignatureReferenceLimits(maxUriUtf8Bytes = 48),
        )
    val signed = roundTrip.sign(message())
    val namedRole = "urn:kotlinxmlsigner:synthetic:long-integration-receiver"
    for (target in listOf(" ", namedRole)) {
        val result = verifier.verify(xml = signed, key = key, expectedTarget = target)
        val rejected = result.verification
        check(rejected is XmlSignatureRejected)
        val failure = rejected.failure
        check(failure is XmlSignatureFailure.Signature)
        check(failure.reason == XmlSignatureRejection.SIGNATURE_SELECTION)
        check(result.body == null && result.timestamp == null && result.headers.isEmpty())
    }
    System.out.println("PASS SPOL009")
}

private fun freshness(requireExpiration: Boolean): XmlSoapTimestampPolicy =
    XmlSoapTimestampPolicy(
        maximumAge = MAXIMUM_AGE_MINUTES.minutes,
        clockSkew = Duration.ZERO,
        isExpirationRequired = requireExpiration,
    )

private fun message(
    created: String? = null,
    expires: String? = null,
    includeOrder: Boolean = false,
): String {
    val requiredHeader = if (includeOrder) """<a:Order wsu:Id="_order">sample</a:Order>""" else ""
    val timestamp =
        if (created == null && expires == null) {
            ""
        } else {
            val creation = created?.let { "<wsu:Created>$it</wsu:Created>" }.orEmpty()
            val expiration = expires?.let { "<wsu:Expires>$it</wsu:Expires>" }.orEmpty()
            """<wsu:Timestamp wsu:Id="_timestamp">$creation$expiration</wsu:Timestamp>"""
        }
    return """
        <soap:Envelope xmlns:soap="$SOAP" xmlns:wsse="$WSSE" xmlns:wsu="$WSU" xmlns:a="$APP">
          <soap:Header>
            $requiredHeader
            <wsse:Security>$timestamp</wsse:Security>
          </soap:Header>
          <soap:Body wsu:Id="_body"><a:Request/></soap:Body>
        </soap:Envelope>
        """
        .trimIndent()
}
