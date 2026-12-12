package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant

private const val ENTRY_LIMIT = 8
private const val EXCESS_DEPTH = 34
private const val EXCESS_NODES = 4096

internal class CertificatePathsTest {
    private val root = PathFixture("Root")
    private val signer = PathFixture("Signer")
    private val anchor = root.issue(root, listOf(caExtension()))
    private val leaf = root.issue(signer)
    private val first = Instant.parse("2026-01-01T00:00:00Z")
    private val last = Instant.parse("2027-01-01T00:00:00Z")
    private val accepted = CertificatePathStatus.PATH_ACCEPTED
    private val limit = CertificatePathStatus.INPUT_LIMIT

    @Test
    fun snapshotsBeforeCheckpoint() {
        val path = mutableListOf(leaf)
        val trusted = mutableListOf(anchor)
        val operation = CertificatePaths {
            leaf.fill(0)
            anchor.fill(0)
            path.clear()
            trusted.clear()
        }
        assertEquals(
            expected = accepted,
            actual = operation.assess(signer = leaf, path = path, anchors = trusted, date = first),
        )
        val cancelled = CertificatePaths { throw CancellationException() }
        assertFailsWith<CancellationException> {
            cancelled.assess(signer = leaf, path = path, anchors = trusted, date = first)
        }
    }

    @Test
    fun enforcesByteAndEntryBudgets() {
        val full = ByteArray(SignedCertificate.MAX_BYTES)
        val over = full + 0
        val many = List(ENTRY_LIMIT) { full }
        assertEquals(expected = limit, actual = assess(signerBytes = over))
        assertEquals(expected = limit, actual = assess(signerBytes = byteArrayOf()))
        assertEquals(expected = limit, actual = assess(path = listOf(over)))
        assertEquals(expected = limit, actual = assess(anchors = listOf(byteArrayOf())))
        assertEquals(expected = limit, actual = assess(anchors = List(ENTRY_LIMIT + 1) { leaf }))
        assertEquals(expected = limit, actual = assess(path = many))
        assertEquals(
            expected = CertificatePathStatus.NO_ANCHORS,
            actual = assess(path = many, anchors = emptyList()),
        )
        assertEquals(expected = limit, actual = assess(path = ReportedEntries(listOf(leaf), 0)))
        assertEquals(
            expected = limit,
            actual = assess(anchors = ReportedEntries(listOf(anchor), 2)),
        )
    }

    @Test
    fun rejectsExcessStructure() {
        var nested = Asn1Sequence(emptyList())
        repeat(EXCESS_DEPTH) { nested = Asn1Sequence(listOf(nested)) }
        val broad = Asn1Sequence(List(EXCESS_NODES) { Asn1.Int(1) })
        for (input in listOf(nested, broad)) {
            val bytes = root.issue(signer, issuerName = input)
            assertEquals(expected = limit, actual = assess(signerBytes = bytes))
        }
    }

    @Test
    fun checksInputPrecedence() {
        val pair = listOf(leaf, leaf.copyOf())
        val roots = listOf(anchor, anchor.copyOf())
        assertEquals(
            expected = CertificatePathStatus.EMPTY_PATH,
            actual = assess(path = emptyList(), anchors = emptyList()),
        )
        assertEquals(
            expected = CertificatePathStatus.NO_ANCHORS,
            actual = assess(path = pair, anchors = emptyList()),
        )
        assertEquals(
            expected = CertificatePathStatus.LEAF_MISMATCH,
            actual = assess(signerBytes = anchor, path = pair),
        )
        assertEquals(
            expected = CertificatePathStatus.DUPLICATE_PATH_CERTIFICATE,
            actual = assess(path = pair, anchors = roots),
        )
        assertEquals(
            expected = CertificatePathStatus.DUPLICATE_ANCHOR,
            actual = assess(anchors = roots),
        )
        assertEquals(
            expected = CertificatePathStatus.LEAF_AS_ANCHOR,
            actual = assess(anchors = listOf(leaf)),
        )
        assertEquals(
            expected = CertificatePathStatus.ANCHOR_IN_PATH,
            actual = assess(path = listOf(leaf, anchor)),
        )
    }

    @Test
    fun checksEndpointPrecision() {
        assertEquals(expected = accepted, actual = assess())
        assertEquals(expected = accepted, actual = assess(date = last))
        assertEquals(
            expected = CertificatePathStatus.NOT_YET_VALID_AT_CALLER_DATE,
            actual = assess(date = first - 1.nanoseconds),
        )
        assertEquals(
            expected = CertificatePathStatus.EXPIRED_AT_CALLER_DATE,
            actual = assess(date = last + 1.nanoseconds),
        )
        assertEquals(
            expected = CertificatePathStatus.DATE_OUT_OF_RANGE,
            actual = assess(date = Instant.fromEpochMilliseconds(Long.MAX_VALUE) + 1.nanoseconds),
        )
    }

    @Test
    fun checksTimeEncoding() {
        val utc = pathTime("260101000000Z")
        val times =
            listOf(
                Asn1.Int(1),
                pathTime("20260101000000Z", Asn1Element.Tag.TIME_GENERALIZED),
                pathTime("2601010000Z"),
                pathTime("260230000000Z"),
                pathTime("250101000000Z"),
            )
        for (end in times) {
            val bytes = root.issue(signer, validity = Asn1Sequence(listOf(utc, end)))
            assertEquals(
                expected = CertificatePathStatus.INVALID_CERTIFICATE,
                actual = assess(signerBytes = bytes),
            )
        }
        val after = pathTime("20500101000000Z", Asn1Element.Tag.TIME_GENERALIZED)
        val mixed = root.issue(signer, validity = Asn1Sequence(listOf(utc, after)))
        assertEquals(expected = accepted, actual = assess(signerBytes = mixed))
    }

    @Test
    fun triesBothHomonyms() {
        val wrong = PathFixture("Root")
        val other = wrong.issue(wrong, listOf(caExtension()))
        assertEquals(expected = accepted, actual = assess(anchors = listOf(other, anchor)))
        assertEquals(expected = accepted, actual = assess(anchors = listOf(anchor, other)))
        assertEquals(
            expected = CertificatePathStatus.INVALID_SIGNATURE,
            actual = assess(anchors = listOf(other)),
        )
        val bad = wrong.issue(wrong)
        assertEquals(
            expected = CertificatePathStatus.INVALID_CONSTRAINTS,
            actual = assess(anchors = listOf(anchor, bad)),
        )
        val expired = Asn1Sequence(listOf(pathTime("210101000000Z"), pathTime("220101000000Z")))
        val old =
            root.issue(
                subject = root,
                extensions = listOf(caExtension()),
                validity = expired,
                algorithm = Asn1Sequence(listOf(pathOid("1.2.3.4"))),
            )
        assertEquals(expected = accepted, actual = assess(anchors = listOf(old)))
    }

    @Test
    fun checksSuppliedOrder() {
        val middle = PathFixture("Issuer")
        val other = PathFixture("Other")
        val issued = middle.issue(signer)
        val next = root.issue(middle, listOf(caExtension()))
        val unrelated = root.issue(other, listOf(caExtension()))
        assertEquals(
            expected = accepted,
            actual = assess(signerBytes = issued, path = listOf(issued, next)),
        )
        assertEquals(
            expected = CertificatePathStatus.MISORDERED_PATH,
            actual = assess(path = listOf(leaf, next)),
        )
        assertEquals(
            expected = CertificatePathStatus.INCOMPLETE_PATH,
            actual = assess(signerBytes = issued, path = listOf(issued, unrelated)),
        )
        assertEquals(
            expected = CertificatePathStatus.UNRESOLVED_ISSUER,
            actual = assess(signerBytes = issued),
        )
    }

    private fun assess(
        signerBytes: ByteArray = leaf,
        path: List<ByteArray> = listOf(signerBytes),
        anchors: List<ByteArray> = listOf(anchor),
        date: Instant = first,
    ) = CertificatePaths {}
        .assess(signer = signerBytes, path = path, anchors = anchors, date = date)
}

private class ReportedEntries(values: List<ByteArray>, override val size: Int) :
    List<ByteArray> by values
