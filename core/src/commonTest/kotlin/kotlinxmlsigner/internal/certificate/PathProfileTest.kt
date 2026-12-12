package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant

internal class PathProfileTest {
    private val root = PathFixture("Root")
    private val issuer = PathFixture("Issuer")
    private val subject = PathFixture("Subject")
    private val anchor = root.issue(root, listOf(caExtension()))
    private val date = Instant.parse("2026-03-01T00:00:00Z")
    private val invalid = CertificatePathStatus.INVALID_CERTIFICATE
    private val constraints = CertificatePathStatus.INVALID_CONSTRAINTS
    private val unsupported = CertificatePathStatus.UNSUPPORTED_CONFIGURATION
    private val empty = Asn1Sequence(emptyList())

    @Test
    fun checksExplicitPolicySchema() {
        val mapping = extension(POLICY_MAPPINGS, empty)
        assertEquals(expected = unsupported, actual = checkIssuer(mapping))
        for (fields in listOf(empty, Asn1Sequence(listOf(Asn1.Int(0))))) {
            assertEquals(
                expected = unsupported,
                actual = checkIssuer(extension(POLICY_CONSTRAINTS, fields)),
            )
        }
        val negative = Asn1Primitive(contextTag(0uL, constructed = false), byteArrayOf(-1))
        val skip = extension(POLICY_CONSTRAINTS, Asn1Sequence(listOf(negative)))
        assertEquals(expected = invalid, actual = checkIssuer(skip))
        val qualifier = Asn1Sequence(listOf(pathOid("1.2.3"), empty))
        val policy = extension(POLICIES, Asn1Sequence(listOf(qualifier)))
        assertEquals(expected = unsupported, actual = checkIssuer(policy))
    }

    @Test
    fun checksConstraintSchema() {
        val invalids =
            listOf(empty, Asn1Sequence(listOf(Asn1.Int(1))), Asn1Sequence(List(3) { empty }))
        for (fields in invalids) {
            assertEquals(
                expected = invalid,
                actual = checkIssuer(extension(NAME_CONSTRAINTS, fields)),
            )
        }
        val directory = Asn1.ExplicitlyTagged(4uL) { +pathName(subject.name) }
        val malformed =
            Asn1.ExplicitlyTagged(4uL) {
                +empty
                +empty
            }
        for ((status, subtree) in
            listOf(
                invalid to Asn1Sequence(listOf(malformed)),
                unsupported to Asn1Sequence(listOf(directory, directory)),
                unsupported to Asn1Sequence(listOf(Asn1.Int(1))),
            )) {
            val frame = Asn1.ExplicitlyTagged(0uL) { +subtree }
            assertEquals(
                expected = status,
                actual = checkIssuer(extension(NAME_CONSTRAINTS, Asn1Sequence(listOf(frame)))),
            )
        }
        val optional = extension(NAME_CONSTRAINTS, empty, critical = false)
        assertEquals(expected = constraints, actual = checkIssuer(optional))
        val forbidden = root.issue(subject, listOf(optional))
        assertEquals(expected = constraints, actual = checkChain(listOf(forbidden)))
    }

    @Test
    fun countsOnlyNonSelfIssued() {
        val directory = Asn1.ExplicitlyTagged(4uL) { +pathName(subject.name) }
        val subtrees = Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(listOf(directory)) }
        val names = extension(NAME_CONSTRAINTS, Asn1Sequence(listOf(subtrees)))
        val upper = root.issue(issuer, listOf(caExtension(0), names))
        val renewed = PathFixture(issuer.name)
        val rollover = issuer.issue(renewed, listOf(caExtension()))
        val leaf = renewed.issue(subject)
        assertEquals(
            expected = CertificatePathStatus.PATH_ACCEPTED,
            actual = checkChain(listOf(leaf, rollover, upper)),
        )
        val other = PathFixture("Other")
        val lower = issuer.issue(other, listOf(caExtension()))
        val different = other.issue(subject)
        val strict = root.issue(issuer, listOf(caExtension(0)))
        val relaxed = root.issue(issuer, listOf(caExtension(1), names))
        for (parent in listOf(strict, relaxed)) {
            assertEquals(
                expected = constraints,
                actual = checkChain(listOf(different, lower, parent)),
            )
        }
    }

    @Test
    fun rejectsInvalidExtensionFields() {
        val extra =
            extension("2.5.29.19", Asn1Sequence(listOf(Asn1.Bool(true), Asn1.Int(0), Asn1.Int(0))))
        val short = Asn1Sequence(listOf(pathOid("1.2.3.5")))
        val wide = Asn1Sequence(List(4) { Asn1.Int(0) })
        for (fields in listOf(extra, short, wide)) {
            assertEquals(
                expected = invalid,
                actual = checkChain(listOf(root.issue(subject, listOf(fields)))),
            )
        }
        val tenthUsageBit = byteArrayOf(6, 0, 64)
        for (bits in listOf(byteArrayOf(0), tenthUsageBit)) {
            val usage = extension("2.5.29.15", Asn1Primitive(Asn1Element.Tag.BIT_STRING, bits))
            assertEquals(expected = invalid, actual = checkIssuer(usage))
        }
    }

    @Test
    fun checksBothTimeBounds() {
        val early = Instant.fromEpochMilliseconds(Long.MIN_VALUE) - 1.nanoseconds
        val cert = root.issue(subject)
        assertEquals(
            expected = CertificatePathStatus.DATE_OUT_OF_RANGE,
            actual = checkChain(listOf(cert), early),
        )
        val epoch = pathTime("490101000000Z")
        val start = pathTime("19490101000000Z", Asn1Element.Tag.TIME_GENERALIZED)
        val tooLong = pathTime("20490101000000.1Z", Asn1Element.Tag.TIME_GENERALIZED)
        for (times in listOf(listOf(epoch), listOf(start, tooLong))) {
            val bytes = root.issue(subject, validity = Asn1Sequence(times))
            assertEquals(expected = invalid, actual = checkChain(listOf(bytes)))
        }
        val old = root.issue(subject, validity = Asn1Sequence(listOf(start, epoch)))
        assertEquals(
            expected = CertificatePathStatus.PATH_ACCEPTED,
            actual = checkChain(listOf(old)),
        )
    }

    @Test
    fun appliesSupportedMatchingRules() {
        val folded = CertificateName.read(pathName(" first  LAST "))
        val same = CertificateName.read(pathName("First Last"))
        assertEquals(expected = folded, actual = same)
        assertEquals(expected = folded.hashCode(), actual = same.hashCode())
        assertNotEquals(illegal = folded, actual = CertificateName.read(pathName("First")))
        val extras = listOf("café", "line\nbreak")
        for (text in extras) {
            val name = CertificateName.read(pathName(text))
            assertEquals(expected = unsupported, actual = assessPath { name.within(folded) })
            assertEquals(expected = unsupported, actual = assessPath { folded.within(name) })
        }
        val longer = Asn1Sequence(pathName("First Last").children + pathName(subject.name).children)
        val base = CertificateName.read(longer)
        assertEquals(expected = false, actual = folded.within(base))
        assertEquals(expected = true, actual = base.within(folded))
    }

    @Test
    fun rejectsInvalidRdns() {
        val rdn = pathName(subject.name).children.single().asSet()
        val repeated = rdn.children.single()
        val malformed =
            listOf(
                Asn1Sequence(listOf(Asn1Set(emptyList()))),
                Asn1Sequence(listOf(Asn1Set(listOf(repeated, repeated)))),
                pathName("   "),
                pathName(value = subject.name, type = "2.5.4.5"),
                pathName(""),
            )
        for (name in malformed) {
            assertEquals(
                expected = invalid,
                actual = assessPath { certificateDer { CertificateName.read(name) } },
            )
        }
    }

    @Test
    fun preservesSignatureStatuses() {
        val outcomes =
            mapOf(
                CertificateSignatureRejection.ALGORITHM_UNAVAILABLE to
                    CertificatePathStatus.UNSUPPORTED_ALGORITHM,
                CertificateSignatureRejection.INVALID_ISSUER_KEY to
                    CertificatePathStatus.DISALLOWED_KEY,
                CertificateSignatureRejection.INVALID_SIGNATURE_ENCODING to
                    CertificatePathStatus.INVALID_SIGNATURE,
                CertificateSignatureRejection.PROVIDER_FAILURE to
                    CertificatePathStatus.EXECUTION_FAILURE,
            )
        for ((reason, status) in outcomes) {
            assertEquals(expected = status, actual = assessPath { rejectCertificate(reason) })
        }
    }

    private fun checkIssuer(extension: Asn1Element): CertificatePathStatus {
        val parent = root.issue(issuer, listOf(caExtension(), extension))
        return checkChain(listOf(issuer.issue(subject), parent))
    }

    private fun checkChain(path: List<ByteArray>, whenChecked: Instant = date) = CertificatePaths {}
        .assess(signer = path.first(), path = path, anchors = listOf(anchor), date = whenChecked)
}
