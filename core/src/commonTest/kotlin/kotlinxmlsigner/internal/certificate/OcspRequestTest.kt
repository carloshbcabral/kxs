package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Runnable
import kotlinxmlsigner.evidence.certificate.OcspRequestCodec
import kotlinxmlsigner.evidence.certificate.OcspRequestException
import kotlinxmlsigner.evidence.certificate.OcspRequestRejection
import kotlinxmlsigner.evidence.certificate.OcspSha256Request
import kotlinxmlsigner.evidence.timestamp.response.RESPONSE_DEPTH
import kotlinxmlsigner.evidence.timestamp.response.RESPONSE_NODES
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

private class RequestWorker(private val onDispatch: () -> Unit = {}) : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        onDispatch()
        block.run()
    }
}

private fun encode(
    target: ByteArray,
    issuer: ByteArray,
    worker: CoroutineDispatcher = RequestWorker(),
): ByteArray {
    var result: Result<ByteArray>? = null
    val codec = OcspRequestCodec(worker)
    val operation = suspend {
        codec.encodeSha256(targetCertificateDer = target, issuerCertificateDer = issuer)
    }
    operation.startCoroutine(Continuation(EmptyCoroutineContext) { result = it })
    return checkNotNull(result).getOrThrow()
}

private fun sha256(bytes: ByteArray): ByteArray =
    checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, bytes))

/** Fresh public keys. Layout changes below exercise request construction without claiming trust. */
internal class OcspRequestTest {
    private val ca = PathFixture("OCSP Issuer")
    private val leaf = PathFixture("OCSP Target")
    private val issuer = ca.issue(ca, listOf(caExtension()))
    private val issuerName = pathName("ocsp issuer")
    private val target = ca.issue(leaf, issuerName = issuerName)
    private val nameHash = sha256(issuerName.derEncoded)
    private val issuerKey = ca.spki.asSequence().children.last()
    private val bits = issuerKey.asPrimitive()
    private val keyHash = sha256(bits.asAsn1BitString().bitCarryingBytes)

    private fun expected(serial: Asn1Element): ByteArray {
        val algorithm = Asn1Sequence(listOf(pathOid("2.16.840.1.101.3.4.2.1")))
        val certId =
            Asn1Sequence(
                listOf(algorithm, Asn1.OctetString(nameHash), Asn1.OctetString(keyHash), serial),
            )
        val request = Asn1Sequence(listOf(certId))
        val requests = Asn1Sequence(listOf(request))
        val tbs = Asn1Sequence(listOf(requests))
        return Asn1Sequence(listOf(tbs)).derEncoded
    }

    private fun versionOne(
        serial: Asn1Element = Asn1.Int(1),
        key: Asn1Element = leaf.spki,
    ): ByteArray {
        val envelope = Asn1Element.parse(target).asSequence().children
        val fields = envelope.first().asSequence().children.drop(2)
        val tbs = Asn1Sequence(listOf(serial) + fields.dropLast(1) + listOf(key))
        return Asn1Sequence(listOf(tbs) + envelope.drop(1)).derEncoded
    }

    private fun rejected(
        input: ByteArray,
        expected: OcspRequestRejection,
        worker: CoroutineDispatcher = RequestWorker(),
    ) {
        for ((a, b) in listOf(input to issuer, target to input)) {
            val failure =
                assertFailsWith<OcspRequestException> {
                    encode(target = a, issuer = b, worker = worker)
                }
            assertEquals(expected = expected, actual = failure.reason)
            assertNull(failure.cause)
        }
    }

    @Test
    fun hashesExactNameAndKeyPayload() {
        val encoded = encode(target, issuer)
        val serial = Asn1.Int(1)
        assertContentEquals(expected = expected(serial), actual = encoded)
        val id =
            OcspSha256Request.certificateId(
                targetCertificate = target,
                issuerCertificate = issuer,
                checkpoint = {},
            )
        assertTrue(id.matches(nameHash, keyHash, serial.derEncoded))
        val otherName = sha256(pathName(ca.name).derEncoded)
        assertFalse(id.matches(otherName, keyHash, serial.derEncoded))
        assertFalse(
            id.matches(
                nameHash = nameHash,
                keyHash = sha256(ca.spki.derEncoded),
                serialDer = serial.derEncoded,
            ),
        )
        assertFalse(id.matches(nameHash, keyHash, Asn1.Int(2).derEncoded))
        encoded.fill(0)
        assertContentEquals(expected = expected(serial), actual = id.encodeRequest())
    }

    @Test
    fun capturesBeforeWorker() {
        val targetCopy = target.copyOf()
        val issuerCopy = issuer.copyOf()
        val worker = RequestWorker {
            targetCopy.fill(0)
            issuerCopy.fill(0)
        }
        val actual = encode(target = targetCopy, issuer = issuerCopy, worker = worker)
        assertTrue(targetCopy.all { it == 0.toByte() } && issuerCopy.all { it == 0.toByte() })
        assertContentEquals(expected = expected(Asn1.Int(1)), actual = actual)
    }

    @Test
    fun checksSerialAndKeyStructure() {
        val high = Asn1.Int(128)
        assertContentEquals(expected = expected(high), actual = encode(versionOne(high), issuer))
        val wide = Asn1Primitive(Asn1Element.Tag.INT, ByteArray(21) { 1 })
        val padded = Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf(0, 1))
        val invalid = OcspRequestRejection.INVALID_CERTIFICATE
        for (bad in listOf(Asn1.Int(0), Asn1.Int(-1), padded, wide, Asn1.Bool(true))) {
            rejected(versionOne(serial = bad), invalid)
        }
        val badKey = Asn1Sequence(listOf(Asn1Sequence(emptyList()), bits))
        rejected(versionOne(key = badKey), invalid)
        rejected(target + byteArrayOf(0), invalid)
        rejected(byteArrayOf(), invalid)
    }

    @Test
    fun boundsBothInputs() {
        val forbidden = RequestWorker { error("Oversized OCSP input reached worker") }
        rejected(
            ByteArray(SignedCertificate.MAX_BYTES + 1),
            OcspRequestRejection.INPUT_LIMIT,
            forbidden,
        )
        rejected(ByteArray(SignedCertificate.MAX_BYTES), OcspRequestRejection.INVALID_CERTIFICATE)
        val structural = OcspRequestRejection.STRUCTURE_LIMIT
        var deep: Asn1Element = Asn1.Int(1)
        repeat(RESPONSE_DEPTH) { deep = Asn1Sequence(listOf(deep)) }
        rejected(deep.derEncoded, structural)
        val many = Asn1Sequence(List(RESPONSE_NODES) { Asn1.Int(1) })
        rejected(many.derEncoded, structural)
    }

    @Test
    fun propagatesCancellation() {
        val cancellation = CancellationException("Request checkpoint")
        val actual =
            assertFailsWith<CancellationException> {
                OcspSha256Request.encode(targetCertificate = target, issuerCertificate = issuer) {
                    throw cancellation
                }
            }
        assertSame(expected = cancellation, actual = actual)
    }
}
