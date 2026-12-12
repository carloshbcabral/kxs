package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.certificate.CertificateSignatureException
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.certificate.PathSubject
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.XmlSignatureFixture

private const val STRICT_RSA_BITS = 3_072
private const val BAD_KEY = "EMBEDDED_CERTIFICATE_IDENTITY_MISMATCH"

internal class DerXadesProfileVerifierTest {
    private val fixture = SignedProfileFixture()
    private val der = fixture.der
    private val signer = fixture.signer
    private val profile = XmlXadesProfile.BASELINE_B_B

    @Test
    fun authenticatesBeforeBinding() {
        for (choice in XmlXadesProfile.entries) {
            val input = der.copyOf()
            val verified =
                verify(xml = fixture.signed(choice), certificate = input, selected = choice) {
                    input.fill(0)
                }
            assertTrue(input.all { it.toInt() == 0 })
            assertEquals(
                expected = SignatureCheckState.VALID,
                actual = verified.result.integrityState,
            )
            val inspection = verified.inspection
            assertEquals(
                expected = XmlXadesProfileStatus.CONFORMS,
                actual = inspection.assessment.status,
            )
            assertEquals(
                expected = 1,
                actual = inspection.assessment.signedPropertiesReferenceIndex,
            )
            assertEquals(
                expected = XmlXadesCertificateBinding.MATCH,
                actual = inspection.certificateBinding,
            )
            assertEquals(expected = FIXTURE_SIGNING_TIME, actual = inspection.claimedSigningTime)
        }
    }

    @Test
    fun neverSelectsAnEmbeddedKey() {
        val different = PathFixture(signer.name)
        val xml = fixture.signed(profile)
        val wrong = verify(xml, different.issue(different))
        assertEquals(expected = SignatureCheckState.INVALID, actual = wrong.result.signatureState)
        val skipped = SignatureCheckState.NOT_EVALUATED
        assertEquals(
            expected = listOf("#p" to skipped, "#sp" to skipped),
            actual = wrong.result.references.map { it.reference.uri to it.state },
        )
        unassessed(wrong)
        val altered = verify(xml.replace(oldValue = ">value<", newValue = ">other<"))
        assertEquals(expected = SignatureCheckState.VALID, actual = altered.result.signatureState)
        assertEquals(
            expected =
                listOf("#p" to SignatureCheckState.INVALID, "#sp" to SignatureCheckState.VALID),
            actual = altered.result.references.map { it.reference.uri to it.state },
        )
        unassessed(altered)
    }

    @Test
    fun enforcesCallerRsaMinimum() {
        val fixture = XmlSignatureFixture()
        val subject =
            object : PathSubject {
                override val name = "Signer"
                override val spki = Asn1Element.parse(fixture.publicKey())
            }
        val certificate = signer.issue(subject)
        val baseline = verify(fixture.xml, certificate)
        assertEquals(expected = SignatureCheckState.VALID, actual = baseline.result.integrityState)
        val strict = XmlSignatureRsaPolicy(minimumBits = STRICT_RSA_BITS)
        val failure =
            assertFailsWith<SignatureOperationException> {
                val _ = verify(xml = fixture.xml, certificate = certificate, rsaPolicy = strict)
            }
        assertEquals(expected = SignatureRejection.KEY_SIZE, actual = failure.reason)
    }

    @Test
    fun checksExactEmbeddedIdentity() {
        val embedded = Base64.encode(der)
        val changed =
            fixture
                .signed(profile)
                .replace(
                    oldValue = embedded,
                    newValue = Base64.encode(signer.issue(PathFixture("Other"))),
                )
        val verified = verify(changed)
        assertEquals(expected = SignatureCheckState.VALID, actual = verified.result.integrityState)
        val inspection = verified.inspection
        assertEquals(
            expected = XmlXadesProfileStatus.REJECTED,
            actual = inspection.assessment.status,
        )
        assertEquals(expected = BAD_KEY, actual = inspection.assessment.reasonCode)
        assertEquals(
            expected = XmlXadesCertificateBinding.MISMATCH,
            actual = inspection.certificateBinding,
        )
        assertNull(inspection.claimedSigningTime)
    }

    @Test
    fun enforcesDerBounds() {
        val xml = fixture.signed(profile)
        for (input in listOf(byteArrayOf(), ByteArray(SignedCertificate.MAX_BYTES + 1))) {
            assertFailsWith<CertificateSignatureException> {
                val _ = verify(xml, input) { error("Checkpoint before size admission") }
            }
        }
        assertFailsWith<CertificateSignatureException> {
            val _ = verify(xml, der + 0.toByte())
        }
        assertFailsWith<CancellationException> {
            val _ = verify(xml) { throw CancellationException("Cancelled") }
        }
    }

    private fun unassessed(result: DerXadesProfileResult) {
        val inspection = result.inspection
        assertEquals(
            expected = XmlXadesProfileStatus.NOT_ASSESSED,
            actual = inspection.assessment.status,
        )
        assertEquals(
            expected = XmlXadesCertificateBinding.NOT_ASSESSED,
            actual = inspection.certificateBinding,
        )
        assertNull(inspection.claimedSigningTime)
        assertNull(inspection.dataReference)
    }

    private fun verify(
        xml: String,
        certificate: ByteArray = der,
        selected: XmlXadesProfile = profile,
        rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
        checkpoint: () -> Unit = {},
    ): DerXadesProfileResult {
        val prepared = fixture.prepare(xml = xml, rsaPolicy = rsaPolicy, checkpoint = checkpoint)
        return prepared.verifier.verify(prepared.signature, certificate, selected)
    }
}
