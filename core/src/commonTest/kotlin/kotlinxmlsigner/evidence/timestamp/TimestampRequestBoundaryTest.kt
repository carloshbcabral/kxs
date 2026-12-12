package kotlinxmlsigner.evidence.timestamp

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlinxmlsigner.internal.crypto.checkDerBounds

private const val TREE_DEPTH = 64
private const val TREE_NODES = 8_192

internal class TimestampRequestBoundaryTest {
    private val algorithm = TimestampDigestAlgorithm.SHA_256
    private val hash = ByteArray(algorithm.digestLength)
    private val oid = ObjectIdentifier(algorithm.oid).encodeToTlv()
    private val identifier = Asn1Sequence(listOf(oid))
    private val imprint = Asn1Sequence(listOf(identifier, Asn1.OctetString(hash)))
    private val required = listOf(Asn1.Int(1), imprint)
    private val minimal = Asn1Sequence(required).derEncoded
    private val invalidDer = TimestampRequestRejection.INVALID_DER

    private fun reject(reason: TimestampRequestRejection, bytes: ByteArray) {
        rejectedRequest(reason) { invokeRequest { decode(bytes) } }
    }

    @Test
    fun rejectsNonCanonicalDer() {
        reject(invalidDer, byteArrayOf())
        reject(invalidDer, minimal.copyOf(minimal.size - 1))
        reject(invalidDer, minimal + minimal)
        reject(
            invalidDer,
            "3081".hexToByteArray() + minimal.copyOfRange(fromIndex = 1, toIndex = minimal.size),
        )
        val padded = Asn1Primitive(Asn1Element.Tag.INT, byteArrayOf(0, 1))
        reject(invalidDer, Asn1Sequence(listOf(padded, imprint)).derEncoded)
        reject(invalidDer, Asn1Sequence(required + padded).derEncoded)
        val nonCanonical = Asn1Primitive(Asn1Element.Tag.BOOL, byteArrayOf(1))
        reject(invalidDer, Asn1Sequence(required + nonCanonical).derEncoded)
    }

    @Test
    fun validatesModelBeforeEncoding() {
        rejectedRequest(TimestampRequestRejection.DIGEST_LENGTH) {
            TimestampRequest(algorithm, byteArrayOf())
        }
        rejectedRequest(TimestampRequestRejection.INVALID_NONCE) {
            TimestampRequest(algorithm, hash, nonce = byteArrayOf())
        }
        rejectedRequest(TimestampRequestRejection.NONCE_LIMIT) {
            TimestampRequest(algorithm, hash, nonce = ByteArray(REQUEST_NONCE_CEILING + 1))
        }
        rejectedRequest(TimestampRequestRejection.POLICY_LIMIT) {
            TimestampRequest(
                algorithm,
                hash,
                requestedPolicy = "1".repeat(REQUEST_POLICY_CEILING + 1),
            )
        }
        rejectedRequest(TimestampRequestRejection.INVALID_POLICY) {
            invokeRequest { encode(TimestampRequest(algorithm, hash, requestedPolicy = "invalid")) }
        }
    }

    @Test
    fun rejectsUnexpectedFields() {
        val invalid = TimestampRequestRejection.INVALID_REQUEST
        val badParameters = Asn1Sequence(listOf(oid, Asn1.Bool(true)))
        val wrongHash = Asn1Sequence(listOf(badParameters, Asn1.OctetString(hash)))
        reject(
            TimestampRequestRejection.INVALID_ALGORITHM_PARAMETERS,
            Asn1Sequence(listOf(Asn1.Int(1), wrongHash)).derEncoded,
        )
        reject(
            TimestampRequestRejection.UNSUPPORTED_VERSION,
            Asn1Sequence(listOf(Asn1.Int(2), imprint)).derEncoded,
        )
        reject(
            TimestampRequestRejection.DER_DEFAULT_PRESENT,
            Asn1Sequence(required + Asn1.Bool(false)).derEncoded,
        )
        reject(
            TimestampRequestRejection.INVALID_NONCE,
            Asn1Sequence(required + Asn1.Int(-1)).derEncoded,
        )
        reject(invalid, Asn1Sequence(required + listOf(Asn1.Int(1), Asn1.Int(2))).derEncoded)
        reject(invalid, Asn1Sequence(required + listOf(Asn1.Bool(true), oid)).derEncoded)
        reject(invalid, Asn1Sequence(emptyList()).derEncoded)
    }

    @Test
    fun boundsPolicyAndNonce() {
        val nonce = byteArrayOf(-1)
        val model =
            TimestampRequest(
                algorithm = algorithm,
                digest = hash,
                requestedPolicy = "1.2.3",
                nonce = nonce,
            )
        val wire = invokeRequest { encode(model) }
        val exact = TimestampRequestLimits(maxNonceBytes = 1, maxPolicyCharacters = 5)
        assertContentEquals(expected = wire, actual = invokeRequest(exact) { encode(decode(wire)) })
        for ((limits, reason) in
            listOf(
                TimestampRequestLimits(maxNonceBytes = 0) to TimestampRequestRejection.NONCE_LIMIT,
                TimestampRequestLimits(maxPolicyCharacters = 4) to
                    TimestampRequestRejection.POLICY_LIMIT,
            )) {
            rejectedRequest(reason) { invokeRequest(limits) { decode(wire) } }
            rejectedRequest(reason) { invokeRequest(limits) { encode(model) } }
        }
    }

    @Test
    fun separatesDepthLimits() {
        var node: Asn1Element = Asn1.Int(1)
        repeat(TREE_DEPTH - 1) { node = Asn1Sequence(listOf(node)) }
        reject(TimestampRequestRejection.DEPTH_LIMIT, node.derEncoded)
        reject(
            TimestampRequestRejection.MATERIALIZATION_LIMIT,
            Asn1Sequence(listOf(node)).derEncoded,
        )
    }

    // A flat wire tree of this size would exceed the byte ceiling before the traversal.
    @Test
    fun countsRootInMaterializedTree() {
        val children = List(TREE_NODES - 1) { Asn1.Int(1) }
        fun checkTree(elements: List<Asn1Element>) {
            Asn1Sequence(elements).checkDerBounds(
                maxNodes = TREE_NODES,
                maxDepth = TREE_DEPTH,
                checkpoint = {},
            ) {
                rejectRequest(TimestampRequestRejection.MATERIALIZATION_LIMIT)
            }
        }
        checkTree(children)
        rejectedRequest(TimestampRequestRejection.MATERIALIZATION_LIMIT) {
            checkTree(children + Asn1.Int(1))
        }
    }

    @Test
    fun propagatesRequestFailures() {
        val cancellation = CancellationException("worker checkpoint")
        val cancelled =
            assertFailsWith<CancellationException> {
                RequestDerDecoder.decode(minimal, TimestampRequestLimits()) { throw cancellation }
            }
        assertSame(expected = cancellation, actual = cancelled)
        val structured = TimestampRequestException(TimestampRequestRejection.POLICY_LIMIT)
        val original =
            assertFailsWith<TimestampRequestException> {
                requestNative(invalidDer) { throw IllegalArgumentException(structured) }
            }
        assertSame(expected = structured, actual = original)
    }

    @Test
    fun preservesFatalErrors() {
        val fatal = AssertionError("fatal")
        val unwrapped =
            assertFailsWith<AssertionError> {
                requestNative(invalidDer) { throw IllegalArgumentException(fatal) }
            }
        assertSame(expected = fatal, actual = unwrapped)
    }
}
