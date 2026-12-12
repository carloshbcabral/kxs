package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlinxmlsigner.evidence.timestamp.RequestDispatcher
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.certificate.caExtension
import kotlinxmlsigner.internal.certificate.extension
import kotlinxmlsigner.internal.certificate.pathName
import kotlinxmlsigner.internal.certificate.pathTime
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

internal const val POLICY = "1.2.3.4"
internal const val OTHER_POLICY = "1.2.3.5"
internal const val FRACTION = "123456789123"
private const val DIRECTORY_TAG = 4uL

internal fun <T> timestampCall(
    context: CoroutineContext = EmptyCoroutineContext,
    call: suspend () -> T,
): T {
    var result: Result<T>? = null
    call.startCoroutine(Continuation(context) { result = it })
    return checkNotNull(result).getOrThrow()
}

internal fun rejectTimestamp(reason: TimestampResponseRejection, call: suspend () -> Unit) {
    val failure = assertFailsWith<TimestampResponseException> { timestampCall(call = call) }
    assertEquals(expected = reason, actual = failure.reason)
    assertNull(failure.cause)
    assertEquals(
        expected = "Timestamp response rejected: ${reason.name}.",
        actual = failure.message,
    )
}

internal fun statusResponse(status: Int, token: ByteArray? = null): ByteArray {
    val info = Asn1Sequence(listOf(Asn1.Int(status)))
    return Asn1Sequence(listOfNotNull(info, token?.let { Asn1Element.parse(it) })).derEncoded
}

internal fun tsaName(name: String) = Asn1.ExplicitlyTagged(DIRECTORY_TAG) { +pathName(name) }

internal fun tsaPurpose(critical: Boolean = true) =
    extension("2.5.29.37", Asn1Sequence(listOf(cmsOid("1.3.6.1.5.5.7.3.8"))), critical)

/** Generate a fresh EC signer. The issuing CA never enters a trust store. */
internal class TimestampFixture {
    private val ca = PathFixture("Test CA")
    private val signer = PathFixture("Test TSA")
    private val sha = TimestampDigestAlgorithm.SHA_256
    private val time = pathTime("20261212010101.${FRACTION}Z", Asn1Element.Tag.TIME_GENERALIZED)
    val input = "canonical timestamp input".encodeToByteArray()
    val digest: ByteArray = hash(input)
    private val imprint = Asn1Sequence(listOf(cmsAlgorithm(sha.oid), Asn1.OctetString(digest)))
    private val fields = listOf(Asn1.Int(1), cmsOid(POLICY), imprint, Asn1.Int(2), time)

    val signerDer = issue(listOf(tsaPurpose()))
    val info = info(signer.name)
    val token = token()
    val response = statusResponse(0, token)
    val verifier = TimestampResponseAuthenticator(workerDispatcher = RequestDispatcher())

    fun anchorDer(): ByteArray = ca.issue(ca, listOf(caExtension()))

    private fun hash(bytes: ByteArray) =
        checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, bytes))

    fun issue(extensions: List<Asn1Element>) = ca.issue(signer, extensions)

    fun info(name: String): ByteArray {
        val hint = Asn1.ExplicitlyTagged(0uL) { +tsaName(name) }
        return Asn1Sequence(fields + listOf(Asn1.Int(1), hint)).derEncoded
    }

    fun request(
        value: ByteArray = digest,
        policy: String? = POLICY,
        nonce: ByteArray? = byteArrayOf(0, 1),
        isRequested: Boolean = true,
    ) =
        TimestampRequest(
            algorithm = sha,
            digest = value,
            requestedPolicy = policy,
            nonce = nonce,
            isCertificateRequested = isRequested,
        )

    fun token(
        der: ByteArray = signerDer,
        content: ByteArray = info,
        isEmbedded: Boolean = true,
        isDamaged: Boolean = false,
    ): ByteArray {
        val id = Asn1Sequence(listOf(Asn1.OctetString(hash(der))))
        val ess = Asn1Sequence(listOf(Asn1Sequence(listOf(id))))
        val attributes =
            listOf(
                cmsAttribute(CONTENT_TYPE_ATTRIBUTE, cmsOid(TST_INFO_OID)),
                cmsAttribute(MESSAGE_DIGEST_ATTRIBUTE, Asn1.OctetString(hash(content))),
                cmsAttribute(ESS_V2_ATTRIBUTE, ess),
            )
        val signature = signer.sign(Asn1Set(attributes).derEncoded)
        if (isDamaged) signature[signature.lastIndex] = (signature.last().toInt() xor 1).toByte()
        return CmsFixture(content = content)
            .token(
                signed = attributes,
                certificates = if (isEmbedded) listOf(Asn1Element.parse(der)) else null,
                signatureAlgorithm = cmsAlgorithm(CMS_EC_SHA256),
                proof = SignerInput(issuerSid(), signature),
            )
    }
}
