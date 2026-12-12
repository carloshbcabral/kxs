package kotlinxmlsigner.qualification.soap.combined

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.XmlSoapSignatureVerifier
import kotlinxmlsigner.XmlSoapTimestampFreshness
import kotlinxmlsigner.XmlSoapTimestampPolicy

private val creation = Instant.parse("2026-11-24T13:00:00Z")
private val expiration = Instant.parse("2026-11-24T13:05:00Z")

internal object FreshnessConsumer {
    suspend fun run(assets: MatrixAssets, observe: (String) -> Unit) {
        val signer = readKey(assets, "signer.spki")
        val unrelated = readKey(assets, "unrelated.spki")
        val verifier = XmlSoapSignatureVerifier()
        val policy =
            XmlSoapTimestampPolicy(
                maximumAge = 10.minutes,
                clockSkew = 2.seconds,
                isExpirationRequired = true,
            )
        val receivedAt = creation + 240.seconds
        for (envelope in listOf("soap11", "soap12")) {
            val signedXml = assets.text("$envelope-body-timestamp.xml")
            val signed = verifier.verify(xml = signedXml, key = signer, requiresTimestamp = true)
            checkClockWindows(
                policy = policy,
                signed = signed,
                receivedAt = receivedAt,
                envelope = envelope,
                observe = observe,
            )

            val shorter =
                XmlSoapTimestampPolicy(
                    maximumAge = 1.minutes,
                    clockSkew = 2.seconds,
                    isExpirationRequired = true,
                )
            val ageBoundary = creation + 60.seconds
            check(
                shorter.evaluate(verification = signed, receivedAt = ageBoundary)
                    is XmlSoapTimestampFreshness.Fresh,
            )
            check(
                shorter.evaluate(verification = signed, receivedAt = ageBoundary + 1.nanoseconds) ==
                    XmlSoapTimestampFreshness.Rejected.MAXIMUM_AGE_EXCEEDED,
            )
            observe("PASS $envelope maximum age stays within configured bound")

            val wrong = verifier.verify(xml = signedXml, key = unrelated, requiresTimestamp = true)
            check(
                policy.evaluate(verification = wrong, receivedAt = receivedAt) ==
                    XmlSoapTimestampFreshness.Rejected.BODY_NOT_AUTHENTICATED,
            )
            observe("PASS $envelope unavailable with unrelated key")

            val withoutTimestamp =
                verifier.verify(xml = assets.text("$envelope-body.xml"), key = signer)
            checkNotNull(withoutTimestamp.body)
            check(
                policy.evaluate(verification = withoutTimestamp, receivedAt = receivedAt) ==
                    XmlSoapTimestampFreshness.Rejected.TIMESTAMP_NOT_AUTHENTICATED,
            )
            observe("PASS $envelope unavailable without a signed timestamp")
        }
    }
}

private fun readKey(assets: MatrixAssets, name: String): PublicKey =
    KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(assets.bytes(name)))

private suspend fun checkClockWindows(
    policy: XmlSoapTimestampPolicy,
    signed: XmlSoapSignatureVerification,
    receivedAt: Instant,
    envelope: String,
    observe: (String) -> Unit,
) {
    val fresh = policy.evaluate(verification = signed, receivedAt = receivedAt)
    check(fresh is XmlSoapTimestampFreshness.Fresh)
    check(fresh.body === signed.body)
    check(
        fresh.createdAt == creation &&
            fresh.expiresAt == expiration &&
            fresh.evaluatedAt == receivedAt,
    )
    observe("PASS $envelope binds exact authenticated Body")

    val boundary = expiration + 2.seconds
    check(
        policy.evaluate(verification = signed, receivedAt = boundary - 1.nanoseconds)
            is XmlSoapTimestampFreshness.Fresh,
    )
    check(
        policy.evaluate(verification = signed, receivedAt = boundary) ==
            XmlSoapTimestampFreshness.Rejected.EXPIRED,
    )
    observe("PASS $envelope rejects at expiration with skew")

    val future = creation - 2.seconds
    check(
        policy.evaluate(verification = signed, receivedAt = future)
            is XmlSoapTimestampFreshness.Fresh,
    )
    check(
        policy.evaluate(verification = signed, receivedAt = future - 1.nanoseconds) ==
            XmlSoapTimestampFreshness.Rejected.CREATED_IN_FUTURE,
    )
    observe("PASS $envelope checks future boundary")
}
