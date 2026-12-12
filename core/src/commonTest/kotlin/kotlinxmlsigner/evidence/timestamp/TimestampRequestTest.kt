package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Runnable

internal class RequestDispatcher(private val before: () -> Unit = {}) : CoroutineDispatcher() {
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        before()
        block.run()
    }
}

internal fun <T> invokeRequest(
    limits: TimestampRequestLimits = TimestampRequestLimits(),
    worker: CoroutineDispatcher = RequestDispatcher(),
    operation: suspend TimestampRequestCodec.() -> T,
): T {
    var result: Result<T>? = null
    operation.startCoroutine(
        TimestampRequestCodec(limits, worker),
        Continuation(EmptyCoroutineContext) {
            result = it
        },
    )
    return checkNotNull(result).getOrThrow()
}

internal fun rejectedRequest(expected: TimestampRequestRejection, action: () -> Unit) {
    val failure = assertFailsWith<TimestampRequestException> { action() }
    assertEquals(expected = expected, actual = failure.reason)
    assertNull(failure.cause)
    assertEquals(
        expected = "Timestamp request rejected: ${expected.name}.",
        actual = failure.message,
    )
}

internal class TimestampRequestTest {
    private val algorithm = TimestampDigestAlgorithm.SHA_256
    private val digest = ByteArray(algorithm.digestLength) { it.toByte() }
    private val minimal = "3034020101302f300b06096086480165030402010420".hexToByteArray() + digest

    @Test
    fun normalizesSha2Parameters() {
        val explicit = "30360201013031300d060960864801650304020105000420".hexToByteArray() + digest
        for (wire in listOf(minimal, explicit)) {
            val request = invokeRequest { decode(wire) }
            assertEquals(expected = algorithm, actual = request.algorithm)
            assertContentEquals(expected = digest, actual = request.digest)
            assertNull(request.requestedPolicy)
            assertNull(request.nonce)
            assertFalse(request.isCertificateRequested)
            assertContentEquals(expected = minimal, actual = invokeRequest { encode(request) })
        }
    }

    @Test
    fun preservesOptionalFields() {
        val policy = "1.2.840.113549"
        for (sha in TimestampDigestAlgorithm.entries) {
            val bytes = ByteArray(sha.digestLength) { (it + 1).toByte() }
            for (nonce in listOf(byteArrayOf(0), ByteArray(REQUEST_NONCE_CEILING) { -1 })) {
                val request =
                    TimestampRequest(
                        algorithm = sha,
                        digest = bytes,
                        requestedPolicy = policy,
                        nonce = nonce,
                        isCertificateRequested = true,
                    )
                val encoded = invokeRequest { encode(request) }
                val copy = invokeRequest { decode(encoded) }
                assertEquals(expected = sha, actual = copy.algorithm)
                assertContentEquals(expected = bytes, actual = copy.digest)
                assertEquals(expected = policy, actual = copy.requestedPolicy)
                assertContentEquals(expected = nonce, actual = copy.nonce)
                assertTrue(copy.isCertificateRequested)
                assertContentEquals(expected = encoded, actual = invokeRequest { encode(copy) })
            }
        }
    }

    @Test
    fun keepsDigestOpaque() {
        var nested: Asn1Element = Asn1.OctetString(ByteArray(12))
        repeat(REQUEST_DEPTH_CEILING + 1) { nested = Asn1Sequence(listOf(nested)) }
        val opaque = nested.derEncoded
        assertEquals(expected = algorithm.digestLength, actual = opaque.size)
        val limits = TimestampRequestLimits(maxDepth = 4)
        val model = TimestampRequest(algorithm, opaque)
        val wire = invokeRequest(limits) { encode(model) }
        assertContentEquals(
            expected = opaque,
            actual = invokeRequest(limits) { decode(wire) }.digest,
        )
    }

    @Test
    fun copiesBeforeWorkerDispatch() {
        val hash = digest.copyOf()
        val nonce = byteArrayOf(0, -1)
        val model = TimestampRequest(algorithm, hash, nonce = nonce)
        hash.fill(0)
        nonce.fill(0)
        model.digest.fill(0)
        checkNotNull(model.nonce).fill(0)
        val wire = invokeRequest { encode(model) }
        val decoded = invokeRequest(worker = RequestDispatcher { wire.fill(0) }) { decode(wire) }
        assertTrue(wire.all { it == 0.toByte() })
        assertContentEquals(expected = digest, actual = decoded.digest)
        assertContentEquals(expected = byteArrayOf(-1), actual = decoded.nonce)
        assertContentEquals(expected = byteArrayOf(0, -1), actual = model.nonce)
    }

    @Test
    fun boundsBytesAndDepth() {
        val good =
            TimestampRequestLimits(
                maxInputBytes = minimal.size,
                maxOutputBytes = minimal.size,
                maxDepth = 4,
            )
        assertContentEquals(
            expected = minimal,
            actual = invokeRequest(good) { encode(decode(minimal)) },
        )
        val shallow = TimestampRequestLimits(maxDepth = 3)
        rejectedRequest(TimestampRequestRejection.DEPTH_LIMIT) {
            invokeRequest(shallow) { decode(minimal) }
        }
        rejectedRequest(TimestampRequestRejection.DEPTH_LIMIT) {
            invokeRequest(shallow) { encode(TimestampRequest(algorithm, digest)) }
        }
        val small =
            TimestampRequestLimits(
                maxInputBytes = minimal.size - 1,
                maxOutputBytes = minimal.size - 1,
            )
        rejectedRequest(TimestampRequestRejection.INPUT_LIMIT) {
            invokeRequest(small, RequestDispatcher { error("Oversized input reached worker") }) {
                decode(minimal)
            }
        }
        rejectedRequest(TimestampRequestRejection.OUTPUT_LIMIT) {
            invokeRequest(small) { encode(TimestampRequest(algorithm, digest)) }
        }
    }
}
