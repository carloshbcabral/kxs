package kotlinxmlsigner.internal.xades

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.certificate.CertificateSignatureException
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.certificate.PathSubject
import kotlinxmlsigner.internal.certificate.SignedCertificate
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEcdsaFormat
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.XmlSignatureFixture
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val DS = SignatureAlgorithms.NAMESPACE
private const val DATA = """<Payload Id="p">value</Payload>"""
private const val TIME = "2026-12-01T00:00:00Z"
private const val STRICT_RSA_BITS = 3_072
private const val ISSUER = "Issuer"
private const val BAD_KEY = "EMBEDDED_CERTIFICATE_IDENTITY_MISMATCH"

internal class DerXadesProfileVerifierTest {
    private val signer = PathFixture(ISSUER)
    private val der = signer.issue(signer)
    private val profile = XmlXadesProfile.BASELINE_B_B

    @Test
    fun authenticatesBeforeBinding() {
        for (choice in XmlXadesProfile.entries) {
            val input = der.copyOf()
            val verified =
                verify(xml = signed(choice), certificate = input, selected = choice) {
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
            assertEquals(expected = TIME, actual = inspection.claimedSigningTime)
        }
    }

    @Test
    fun neverSelectsAnEmbeddedKey() {
        val different = PathFixture(ISSUER)
        val xml = signed(profile)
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
            signed(profile)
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
        val xml = signed(profile)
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
        var isReady = false
        val work = XmlSelectionWork(XmlReferenceLimits()) { if (isReady) checkpoint() }
        val ids = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
        val snapshot = XmlSnapshot.prepare(xml = xml, idPolicy = ids, work = work)
        val tree = SignatureTree(snapshot, work)
        val signature = tree.elements(snapshot.rootKey).last()
        val verifier =
            DerXadesProfileVerifier(
                tree = tree,
                limits = SignatureOperationLimits(),
                xmlOutputLimit = XmlLimits().maxOutputBytes,
                rsaPolicy = rsaPolicy,
            )
        isReady = true
        return verifier.verify(signature, certificate, selected)
    }

    private fun signed(choice: XmlXadesProfile): String {
        val properties = properties(choice)
        val data = reference(attributes = """Id="r" URI="#p"""", text = DATA)
        val props =
            reference(attributes = """Type="$PROPERTIES_TYPE" URI="#sp"""", text = properties)
        val info =
            """<ds:SignedInfo xmlns:ds="$DS"><ds:CanonicalizationMethod Algorithm="${SignatureAlgorithms.EXCLUSIVE}">""" +
                """</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${SignatureAlgorithms.ECDSA_SHA256}">""" +
                "</ds:SignatureMethod>$data$props</ds:SignedInfo>"
        val signature =
            SignatureEcdsaFormat.forCreation(
                signer.sign(info.encodeToByteArray()),
                EcdsaSignatureCurve.P256,
            ) {}
        return """<Envelope>$DATA<ds:Signature xmlns:ds="$DS" Id="s">$info""" +
            "<ds:SignatureValue>${Base64.encode(signature)}</ds:SignatureValue>" +
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${Base64.encode(der)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>" +
            """<ds:Object><x:QualifyingProperties xmlns:x="$PROFILE_NS" Target="#s">$properties""" +
            "</x:QualifyingProperties></ds:Object></ds:Signature></Envelope>"
    }

    private fun properties(choice: XmlXadesProfile): String {
        val isClassic = choice == XmlXadesProfile.CLASSIC_BES
        val element = if (isClassic) "SigningCertificate" else "SigningCertificateV2"
        val issuer =
            if (isClassic) {
                "<x:IssuerSerial><ds:X509IssuerName>CN=$ISSUER</ds:X509IssuerName>" +
                    "<ds:X509SerialNumber>1</ds:X509SerialNumber></x:IssuerSerial>"
            } else {
                ""
            }
        return """<x:SignedProperties xmlns:ds="$DS" xmlns:x="$PROFILE_NS" Id="sp">""" +
            "<x:SignedSignatureProperties><x:SigningTime>$TIME</x:SigningTime>" +
            "<x:$element><x:Cert><x:CertDigest>${digest(der)}</x:CertDigest>$issuer</x:Cert></x:$element>" +
            "</x:SignedSignatureProperties><x:SignedDataObjectProperties>" +
            """<x:DataObjectFormat ObjectReference="#r"><x:MimeType>text/xml</x:MimeType></x:DataObjectFormat>""" +
            "</x:SignedDataObjectProperties></x:SignedProperties>"
    }

    private fun reference(attributes: String, text: String): String =
        "<ds:Reference $attributes>${digest(text.encodeToByteArray())}</ds:Reference>"

    private fun digest(bytes: ByteArray): String {
        val value = CryptographyProvider.Default.get(SHA256).hasher().hashBlocking(bytes)
        return """<ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"></ds:DigestMethod>""" +
            "<ds:DigestValue>${Base64.encode(value)}</ds:DigestValue>"
    }
}
