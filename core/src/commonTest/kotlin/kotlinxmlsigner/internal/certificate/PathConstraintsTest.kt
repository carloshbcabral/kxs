package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Instant
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

internal class PathConstraintsTest {
    private val root = PathFixture("Root")
    private val issuer = PathFixture("Issuer")
    private val signer = PathFixture("Signer")
    private val anchor = root.issue(root, listOf(caExtension()))
    private val date = Instant.parse("2026-06-01T00:00:00Z")
    private val accepted = CertificatePathStatus.PATH_ACCEPTED
    private val malformed = CertificatePathStatus.INVALID_CERTIFICATE
    private val invalid = CertificatePathStatus.INVALID_CONSTRAINTS
    private val unsupported = CertificatePathStatus.UNSUPPORTED_CONFIGURATION
    private val unknownOid = "1.2.3"
    private val identifier = pathOid("1.2.3.4")

    @Test
    fun validatesExtensionSyntax() {
        val unknown = extension(unknownOid, Asn1.Int(1))
        val optional = extension(unknownOid, Asn1.Int(1), critical = false)
        assertEquals(expected = invalid, actual = assess(leaf = listOf(unknown)))
        assertEquals(expected = accepted, actual = assess(leaf = listOf(optional)))
        assertEquals(expected = malformed, actual = assess(leaf = listOf(optional, unknown)))
        assertEquals(expected = malformed, actual = assess(leaf = listOf(caExtension(-1))))
        val explicitFalse = extension("2.5.29.19", Asn1Sequence(listOf(Asn1.Bool(false))))
        assertEquals(expected = malformed, actual = assess(leaf = listOf(explicitFalse)))
        val denied = Asn1Primitive(Asn1Element.Tag.BIT_STRING, byteArrayOf(7, -128))
        assertEquals(
            expected = invalid,
            actual = assess(extra = listOf(extension("2.5.29.15", denied))),
        )
    }

    @Test
    fun restrictsEku() {
        val oid = "2.5.29.37"
        val eku = extension(oid, Asn1Sequence(listOf(identifier)))
        val repeated = extension(oid, Asn1Sequence(listOf(identifier, identifier)))
        assertEquals(expected = accepted, actual = assess(leaf = listOf(eku)))
        assertEquals(expected = unsupported, actual = assess(extra = listOf(eku)))
        assertEquals(expected = malformed, actual = assess(leaf = listOf(repeated)))
        assertEquals(
            expected = malformed,
            actual = assess(leaf = listOf(extension(oid, Asn1Sequence(emptyList())))),
        )
    }

    @Test
    fun comparesDirectoryForms() {
        val ia5 = pathName("Root", tag = Asn1Element.Tag.STRING_IA5)
        val country = pathName(value = "BR", type = "2.5.4.6")
        val short = pathName(value = "B", type = "2.5.4.6", tag = Asn1Element.Tag.STRING_PRINTABLE)
        val printable = pathName("  ROOT   ", tag = Asn1Element.Tag.STRING_PRINTABLE)
        for ((name, status) in
            listOf(
                ia5 to unsupported,
                country to malformed,
                short to malformed,
                printable to accepted,
            )) {
            val entry = root.issue(signer, issuerName = name)
            assertEquals(
                expected = status,
                actual =
                    CertificatePaths {}
                        .assess(
                            signer = entry,
                            path = listOf(entry),
                            anchors = listOf(anchor),
                            date = date,
                        ),
            )
        }
    }

    @Test
    fun checksEverySubtree() {
        val allowed = pathName("signer")
        val unknown = pathName(value = "Signer", type = unknownOid)
        val permitted = constraints(listOf(allowed))
        val subjectAlt = extension(ALT_NAME, Asn1Sequence(emptyList()), critical = false)
        assertEquals(expected = accepted, actual = assess(extra = listOf(permitted)))
        assertEquals(
            expected = invalid,
            actual = assess(extra = listOf(constraints(listOf(allowed), excluded = true))),
        )
        assertEquals(
            expected = invalid,
            actual = assess(extra = listOf(constraints(listOf(pathName("Other"))))),
        )
        assertEquals(
            expected = unsupported,
            actual = assess(extra = listOf(permitted), leaf = listOf(subjectAlt)),
        )
        assertEquals(
            expected = unsupported,
            actual = assess(extra = listOf(constraints(listOf(allowed, unknown)))),
        )
        assertEquals(
            expected = unsupported,
            actual = assess(extra = listOf(constraints(listOf(unknown, allowed)))),
        )
    }

    @Test
    fun enforcesExplicitPolicy() {
        val explicit = Asn1Primitive(contextTag(0uL, constructed = false), byteArrayOf(0))
        val require = extension(POLICY_CONSTRAINTS, Asn1Sequence(listOf(explicit)))
        val policy = extension(POLICIES, Asn1Sequence(listOf(Asn1Sequence(listOf(identifier)))))
        val any =
            extension(POLICIES, Asn1Sequence(listOf(Asn1Sequence(listOf(pathOid("2.5.29.32.0"))))))
        assertEquals(
            expected = accepted,
            actual = assess(extra = listOf(require, policy), leaf = listOf(policy)),
        )
        assertEquals(expected = invalid, actual = assess(extra = listOf(require, policy)))
        assertEquals(
            expected = invalid,
            actual = assess(extra = listOf(require), leaf = listOf(policy)),
        )
        assertEquals(expected = unsupported, actual = assess(leaf = listOf(any)))
        val inhibited = extension(INHIBIT_ANY, Asn1.Int(0))
        assertEquals(expected = unsupported, actual = assess(extra = listOf(inhibited)))
    }

    @Test
    fun classifiesProviderFailures() {
        val outcomes =
            mapOf(
                SignatureRejection.ALGORITHM_UNAVAILABLE to
                    CertificatePathStatus.UNSUPPORTED_ALGORITHM,
                SignatureRejection.KEY_UNUSABLE to CertificatePathStatus.DISALLOWED_KEY,
                SignatureRejection.PROVIDER_FAILURE to CertificatePathStatus.EXECUTION_FAILURE,
            )
        for ((failure, expected) in outcomes) {
            assertEquals(expected = expected, actual = assessPath { rejectSignature(failure) })
        }
    }

    private fun assess(
        extra: List<Asn1Element> = emptyList(),
        leaf: List<Asn1Element> = emptyList(),
    ): CertificatePathStatus {
        val issued = issuer.issue(signer, leaf)
        val middle = root.issue(issuer, listOf(caExtension(0)) + extra)
        return CertificatePaths {}
            .assess(
                signer = issued,
                path = listOf(issued, middle),
                anchors = listOf(anchor),
                date = date,
            )
    }

    private fun constraints(names: List<Asn1Element>, excluded: Boolean = false): Asn1Element {
        val field =
            Asn1.ExplicitlyTagged(if (excluded) 1uL else 0uL) {
                for (name in names) {
                    +Asn1Sequence(listOf(Asn1.ExplicitlyTagged(4uL) { +name }))
                }
            }
        return extension(NAME_CONSTRAINTS, Asn1Sequence(listOf(field)))
    }
}
