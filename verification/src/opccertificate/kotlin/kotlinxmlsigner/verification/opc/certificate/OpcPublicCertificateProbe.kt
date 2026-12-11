package kotlinxmlsigner.verification.opc.certificate

import java.io.File
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackage
import kotlinxmlsigner.OpcPackageVerification
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcSignatureCandidate
import kotlinxmlsigner.OpcVerificationRejection
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState

private const val DOCUMENT_PART = "doc.xml"
internal const val X509_CERTIFICATE = "X509Certificate"
internal const val KEY_INFO = "KeyInfo"
private val expectedWrongKey = OpcVerificationRejection.SIGNATURE_INTEGRITY_MISMATCH
private val rejectedCertificate = OpcVerificationRejection.EMBEDDED_CERTIFICATE_REJECTED
private const val CERTIFICATE_LINE_WIDTH = 64

/** Checks the public OPC certificate-verification API using synthetic signed archives. */
internal object OpcPublicCertificateProbe {
    @JvmStatic
    fun main(arguments: Array<String>) {
        val (fixtureRoot, outputRoot) = arguments.also { check(it.size == 2) }
        runCertificateAdmission(fixtures = File(fixtureRoot), work = File(outputRoot))
    }
}

internal fun runCertificateAdmission(fixtures: File, work: File): Unit = runBlocking {
    check(work.mkdir())
    val verifier = OpcPackageVerifier()
    val input = File(fixtures, "trusted.package")
    val opened = verifier.open(input)
    val owned =
        CertificateArchive(
            verifier = verifier,
            input = input,
            work = work,
            opened = opened,
            candidate = embeddedCandidate(opened),
        )
    val expectedDer = File(fixtures, "leaf.cer").readBytes()
    val unrelatedDer = File(fixtures, "unrelated.cer").readBytes()
    checkOwnedCertificate(owned, expectedDer)
    checkCandidateAdmission(owned, expectedDer)
    checkCertificateShape(owned, unrelatedDer)

    val otherInput = File(fixtures, "signed.package")
    val external = verifier.open(otherInput)
    val other =
        CertificateArchive(
            verifier = verifier,
            input = otherInput,
            work = work,
            opened = external,
            candidate = external.signatures().single(),
        )
    checkWindowsBase(other, File(fixtures, "signer.cer").readBytes(), unrelatedDer)
    checkCertificateAdmission(owned, expectedDer)
}

private suspend fun checkOwnedCertificate(archive: CertificateArchive, expectedDer: ByteArray) {
    val result = archive.opened.verifyEmbeddedCertificate(archive.candidate)
    val content = successful(result)
    check(checkNotNull(content.copySignerCertificateDer()).contentEquals(expectedDer))
    check(
        checkNotNull(content.copyWholePart("/$DOCUMENT_PART"))
            .contentEquals(archive.readPart(DOCUMENT_PART)),
    )
    pass("exact-owned-certificate-and-content")

    val first = checkNotNull(content.copySignerCertificateDer())
    first.fill(0)
    check(checkNotNull(content.copySignerCertificateDer()).contentEquals(expectedDer))
    pass("defensive-der-copy")

    val claims = result.assessments
    check(
        listOf(
                claims.signerTrust,
                claims.certificatePath,
                claims.revocation,
                claims.time,
                claims.profile,
            )
            .all { it == XmlSignatureAssessmentState.NOT_ASSESSED },
    )
    pass("trust-not-assessed")

    val expectedKey = certificateKey(expectedDer)
    check(
        successful(archive.opened.verify(archive.candidate, expectedKey))
            .copySignerCertificateDer() == null,
    )
    pass("caller-key-does-not-issue-certificate")
}

private suspend fun checkCandidateAdmission(archive: CertificateArchive, expectedDer: ByteArray) {
    val changed =
        archive.rewritePart(
            case = "altered-content",
            part = DOCUMENT_PART,
        ) {
            "<doc>Edited</doc>".encodeToByteArray()
        }
    rejected(
        result = changed.verifyEmbeddedCertificate(embeddedCandidate(changed)),
        reason = OpcVerificationRejection.PART_DIGEST_MISMATCH,
        integrity = XmlSignatureCheckState.INVALID,
    )
    pass("tampered-part")

    val foreign = archive.reopen()
    rejected(
        foreign.verifyEmbeddedCertificate(archive.candidate),
        OpcVerificationRejection.FOREIGN_CANDIDATE,
    )
    pass("foreign-candidate")

    val withoutKeyInfo =
        archive.replaced(case = "missing", original = archive.section(KEY_INFO), replacement = "")
    val candidate = embeddedCandidate(withoutKeyInfo)
    rejected(
        withoutKeyInfo.verifyEmbeddedCertificate(candidate),
        OpcVerificationRejection.MISSING_EMBEDDED_CERTIFICATE,
    )
    check(
        successful(withoutKeyInfo.verify(candidate, certificateKey(expectedDer)))
            .copySignerCertificateDer() == null,
    )
    pass("no-keyinfo")
}

private suspend fun checkCertificateShape(archive: CertificateArchive, unrelatedDer: ByteArray) {
    val keyInfo = archive.section(KEY_INFO)
    val certificate = archive.section(X509_CERTIFICATE)
    val duplicate =
        archive.replaced(
            case = "duplicate-keyinfo",
            original = keyInfo,
            replacement = keyInfo + keyInfo,
        )
    rejected(duplicate.verifyEmbeddedCertificate(embeddedCandidate(duplicate)), rejectedCertificate)
    pass("ambiguous-keyinfo")

    val multiple =
        archive.replaced(
            case = "duplicate-certificate",
            original = certificate,
            replacement = certificate + certificate,
        )
    rejected(multiple.verifyEmbeddedCertificate(embeddedCandidate(multiple)), rejectedCertificate)
    pass("ambiguous-certificate")

    val malformedBase64 =
        archive.replaced(
            case = "malformed-base64",
            original = certificate,
            replacement = "<$X509_CERTIFICATE>%%%</$X509_CERTIFICATE>",
        )
    rejected(
        malformedBase64.verifyEmbeddedCertificate(embeddedCandidate(malformedBase64)),
        rejectedCertificate,
    )
    pass("malformed-base64")

    val malformedDer =
        archive.replaced(
            case = "malformed-der",
            original = certificate,
            replacement = "<$X509_CERTIFICATE>AA==</$X509_CERTIFICATE>",
        )
    rejected(
        malformedDer.verifyEmbeddedCertificate(embeddedCandidate(malformedDer)),
        rejectedCertificate,
    )
    pass("malformed-der")

    val unrelated = Base64.getEncoder().encodeToString(unrelatedDer)
    val mismatched =
        archive.replaced(
            case = "different-certificate",
            original = certificate,
            replacement = "<$X509_CERTIFICATE>$unrelated</$X509_CERTIFICATE>",
        )
    rejected(
        result = mismatched.verifyEmbeddedCertificate(embeddedCandidate(mismatched)),
        reason = expectedWrongKey,
        integrity = XmlSignatureCheckState.INVALID,
    )
    pass("wrong-embedded-key")
}

private suspend fun checkWindowsBase(
    archive: CertificateArchive,
    expectedDer: ByteArray,
    unrelatedDer: ByteArray,
) {
    val embedded = successful(archive.opened.verifyEmbeddedCertificate(archive.candidate))
    check(checkNotNull(embedded.copySignerCertificateDer()).contentEquals(expectedDer))
    pass("windowsbase-embedded-certificate")

    for (name in listOf("KeyName", "KeyValue")) {
        val hint = archive.section(name)
        val ambiguous =
            archive.replaced(case = "duplicate-$name", original = hint, replacement = hint + hint)
        rejected(
            ambiguous.verifyEmbeddedCertificate(ambiguous.signatures().single()),
            rejectedCertificate,
        )
    }
    pass("windowsbase-duplicate-hints")

    val otherKey = certificateKey(unrelatedDer)
    check(otherKey is RSAPublicKey)
    val otherModulus = otherKey.modulus.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
    val alternate = Base64.getEncoder().encodeToString(otherModulus)
    val inert =
        archive.replaced(
            case = "inert-keyvalue",
            original = archive.section("Modulus"),
            replacement = "<Modulus>$alternate</Modulus>",
        )
    val certificateForInert =
        successful(inert.verifyEmbeddedCertificate(inert.signatures().single()))
    check(checkNotNull(certificateForInert.copySignerCertificateDer()).contentEquals(expectedDer))
    pass("windowsbase-keyvalue-does-not-select-key")
}

private suspend fun checkCertificateAdmission(archive: CertificateArchive, expectedDer: ByteArray) {
    val keyInfo = archive.section(KEY_INFO)
    val certificate = archive.section(X509_CERTIFICATE)
    val lexical = Base64.getEncoder().encodeToString(expectedDer)
    val positions =
        certificateAdmissionCases(
            keyInfo = keyInfo,
            certificate = certificate,
            expectedDer = expectedDer,
        )
    for ((label, changed) in positions) {
        val packageValue = archive.replaced(case = label, original = keyInfo, replacement = changed)
        rejected(
            packageValue.verifyEmbeddedCertificate(embeddedCandidate(packageValue)),
            rejectedCertificate,
        )
        pass(label)
    }
    val whitespace =
        archive.replaced(
            case = "certificate-xml-whitespace",
            original = lexical,
            replacement = lexical.chunked(CERTIFICATE_LINE_WIDTH).joinToString("\n"),
        )
    val verified = successful(whitespace.verifyEmbeddedCertificate(embeddedCandidate(whitespace)))
    check(checkNotNull(verified.copySignerCertificateDer()).contentEquals(expectedDer))
    pass("certificate-xml-whitespace")
}

private fun certificateKey(der: ByteArray): PublicKey =
    der.inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it).publicKey
    }

private fun successful(result: OpcPackageVerification) =
    checkNotNull(result.content) {
            "Expected verified content, got " + result.integrity + "/" + result.rejection
        }
        .also {
            check(result.integrity == XmlSignatureCheckState.VALID && result.rejection == null)
        }

private fun rejected(
    result: OpcPackageVerification,
    reason: OpcVerificationRejection,
    integrity: XmlSignatureCheckState = XmlSignatureCheckState.NOT_EVALUATED,
) {
    check(result.integrity == integrity && result.rejection == reason && result.content == null) {
        "Expected $integrity/$reason, got " + result.integrity + "/" + result.rejection
    }
}

private fun embeddedCandidate(opened: OpcPackage): OpcSignatureCandidate =
    opened.signatures().single { it.partName.startsWith("/_xmlsignatures/sig-") }

private fun pass(label: String) = System.out.println("PASS opc-embedded-certificate-$label")
