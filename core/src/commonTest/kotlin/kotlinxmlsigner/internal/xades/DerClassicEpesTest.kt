package kotlinxmlsigner.internal.xades

import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.XmlClassicEpesPolicyStatus
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState

private const val ID = "urn:test:policy"
private const val SPURI = "https://example.org/v1"
private const val DOCUMENT = "test\r\n"
private const val SMALL_VISIT_LIMIT = 128

internal class DerClassicEpesTest {
    private val fixture = SignedProfileFixture()
    private val der = fixture.der

    @Test
    fun matchesExactPolicy() {
        val xml = fixture.signed(XmlXadesProfile.CLASSIC_BES, explicitPolicy())
        val bytes = DOCUMENT.encodeToByteArray()
        val policy = XmlClassicEpesPolicy(identifier = ID, permittedSpuri = SPURI, document = bytes)
        bytes.fill(0)
        val input = der.copyOf()
        val result = verify(xml = xml, certificate = input, policy = policy) { input.fill(0) }
        val inspection = result.inspection
        assertEquals(expected = XmlClassicEpesPolicyStatus.MATCH, actual = inspection.policy.status)
        assertEquals(expected = 1, actual = inspection.assessment.signedPropertiesReferenceIndex)
        val data = assertNotNull(inspection.dataReference)
        assertEquals(expected = 0, actual = data.index)
        assertEquals(
            expected = result.result.references[0].selection?.targetKey,
            actual = data.target,
        )
        assertEquals(
            expected = XmlXadesCertificateBinding.MATCH,
            actual = inspection.certificateBinding,
        )
        assertEquals(
            expected = XmlXadesProfileStatus.CONFORMS,
            actual = inspection.assessment.status,
        )
        assertNull(inspection.policy.reason)
        for ((expected, reason) in
            listOf(
                policy(id = "urn:test:Policy") to "POLICY_IDENTIFIER_MISMATCH",
                policy(spuri = SPURI + "/") to "POLICY_SPURI_MISMATCH",
                policy(document = "test\n") to "POLICY_DIGEST_MISMATCH",
            )) {
            val outcome = verify(xml = xml, policy = expected).inspection.policy
            assertEquals(expected = XmlClassicEpesPolicyStatus.REJECTED, actual = outcome.status)
            assertEquals(expected = reason, actual = outcome.reason)
        }
    }

    @Test
    fun distinguishesPolicyFaults() {
        val explicit = explicitPolicy()
        val implied =
            "<x:SignaturePolicyIdentifier><x:SignaturePolicyImplied></x:SignaturePolicyImplied></x:SignaturePolicyIdentifier>"
        val empty = "<x:SignaturePolicyIdentifier></x:SignaturePolicyIdentifier>"
        val unsupported =
            listOf(
                implied to "POLICY_IMPLIED",
                explicit.replace(
                    oldValue = "<x:SigPolicyId>",
                    newValue = "<ds:Transforms></ds:Transforms><x:SigPolicyId>",
                ) to "POLICY_TRANSFORMS",
                explicit.replace(oldValue = SignatureAlgorithms.SHA256, newValue = "urn:other") to
                    "POLICY_DIGEST_ALGORITHM",
                explicit.replace(oldValue = "x:SPURI", newValue = "x:Other") to
                    "POLICY_QUALIFIER_SYNTAX",
            )
        val rejected =
            listOf(
                "" to "POLICY_PROPERTY_MISSING",
                empty to "POLICY_CHOICE",
                explicit.replace(oldValue = "ds:DigestValue", newValue = "ds:Other") to
                    "POLICY_DIGEST_STRUCTURE",
            )
        for ((cases, status) in
            listOf(
                unsupported to XmlClassicEpesPolicyStatus.UNSUPPORTED,
                rejected to XmlClassicEpesPolicyStatus.REJECTED,
            )) {
            for ((body, reason) in cases) {
                val xml = fixture.signed(XmlXadesProfile.CLASSIC_BES, body)
                val assessment = verify(xml = xml, policy = policy()).inspection.policy
                assertEquals(expected = reason, actual = assessment.reason)
                assertEquals(expected = status, actual = assessment.status)
            }
        }
    }

    @Test
    fun bindsPolicyToSignature() {
        val xml = fixture.signed(XmlXadesProfile.CLASSIC_BES, explicitPolicy())
        val invalid = xml.replace(oldValue = ">value<", newValue = ">other<")
        val changed =
            xml.replace(
                oldValue = Base64.encode(der),
                newValue = Base64.encode(fixture.signer.issue(PathFixture("Other"))),
            )
        val different = PathFixture("Other")
        val wrong = verify(xml = xml, certificate = different.issue(different), policy = policy())
        val tampered = verify(xml = invalid, policy = policy())
        val mismatch = verify(xml = changed, policy = policy())
        assertEquals(expected = SignatureCheckState.INVALID, actual = wrong.result.signatureState)
        assertEquals(expected = SignatureCheckState.VALID, actual = tampered.result.signatureState)
        assertEquals(
            expected = SignatureCheckState.INVALID,
            actual = tampered.result.references[0].state,
        )
        assertEquals(
            expected = XmlXadesCertificateBinding.MISMATCH,
            actual = mismatch.inspection.certificateBinding,
        )
        for (result in listOf(wrong, tampered, mismatch)) {
            assertEquals(
                expected = XmlClassicEpesPolicyStatus.NOT_ASSESSED,
                actual = result.inspection.policy.status,
            )
        }
    }

    @Test
    fun keepsCancellationAndLimits() {
        val xml = fixture.signed(XmlXadesProfile.CLASSIC_BES, explicitPolicy())
        val cancelled = CancellationException("Policy cancelled")
        val caught =
            assertFailsWith<CancellationException> {
                val _ = verify(xml = xml, policy = policy()) { throw cancelled }
            }
        assertSame(expected = cancelled, actual = caught)
        val limited =
            fixture.prepare(
                xml = xml,
                limits = XmlReferenceLimits(maxSelectionVisits = SMALL_VISIT_LIMIT),
            )
        val exhausted =
            assertFailsWith<XmlReferenceException> {
                val _ = limited.verifier.verifyClassicEpes(limited.signature, der, policy())
            }
        assertEquals(expected = XmlReferenceRejection.SELECTION_LIMIT, actual = exhausted.reason)
    }

    private fun policy(id: String = ID, spuri: String = SPURI, document: String = DOCUMENT) =
        XmlClassicEpesPolicy(
            identifier = id,
            permittedSpuri = spuri,
            document = document.encodeToByteArray(),
        )

    private fun explicitPolicy(): String =
        "<x:SignaturePolicyIdentifier><x:SignaturePolicyId>" +
            "<x:SigPolicyId><x:Identifier>$ID</x:Identifier></x:SigPolicyId>" +
            "<x:SigPolicyHash>${fixture.digest(DOCUMENT.encodeToByteArray())}</x:SigPolicyHash>" +
            "<x:SigPolicyQualifiers><x:SigPolicyQualifier><x:SPURI>$SPURI</x:SPURI>" +
            "</x:SigPolicyQualifier></x:SigPolicyQualifiers></x:SignaturePolicyId></x:SignaturePolicyIdentifier>"

    private fun verify(
        xml: String,
        policy: XmlClassicEpesPolicy,
        certificate: ByteArray = der,
        checkpoint: () -> Unit = {},
    ): DerXadesProfileResult {
        val prepared = fixture.prepare(xml = xml, checkpoint = checkpoint)
        return prepared.verifier.verifyClassicEpes(prepared.signature, certificate, policy)
    }
}
