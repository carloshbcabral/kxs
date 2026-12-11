package kotlinxmlsigner.verification.opc.positive

import java.io.File
import java.security.KeyPair
import java.security.KeyStore
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackage
import kotlinxmlsigner.OpcPackageSignatureCreator
import kotlinxmlsigner.OpcPackageSigningException
import kotlinxmlsigner.OpcPackageSigningOptions
import kotlinxmlsigner.OpcPackageSigningRejection
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcPartCoverage
import kotlinxmlsigner.XmlSignatureCheckState

private const val ARGUMENT_COUNT = 2
private const val TEST_IDENTITY_ALIAS = "synthetic"
private const val TEST_IDENTITY_PASSWORD = "fixture-only"
private val outOfRangeTime = Instant.parse("+10000-01-01T00:00:00Z")
private val contentParts = listOf("/alpha.xml", "/beta.xml")

/** Runs the positive OPC package interoperability matrix with public library calls. */
internal object OpcPositiveProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val (fixtures, output) = arguments.also { check(it.size == ARGUMENT_COUNT) }
        val fixtureRoot = File(fixtures)
        val outputRoot = File(output)
        check(fixtureRoot.isDirectory && outputRoot.mkdir())

        val signer = readIdentity(File(fixtureRoot, "synthetic.p12"))
        val verifier = OpcPackageVerifier()
        val unsigned = File(fixtureRoot, "unsigned.opc")
        val source = verifier.open(unsigned)
        check(source.signatures().isEmpty())
        val signing = SigningCases(source = source, output = outputRoot, signer = signer)
        signing.checkMatchingCertificate()
        System.out.println("PASS OPCP001")
        signing.checkRejected(
            OpcPackageSigningOptions(
                partNames = contentParts,
                claimedTime = signer.certificate.notBefore.toInstant(),
                certificate = readCertificate(File(fixtureRoot, "unrelated.cer")),
            ),
        )
        System.out.println("PASS OPCP002")
        signing.checkRejected(
            OpcPackageSigningOptions(partNames = contentParts, claimedTime = outOfRangeTime),
        )
        System.out.println("PASS OPCP003")
        verifyIndependent(
            verifier = verifier,
            fixture = File(fixtureRoot, "independent.opc"),
            key = signer.keys.public,
        )
        System.out.println("PASS OPCP004")
    }
}

// Keep the key handle outside generated diagnostic and equality methods.
@Suppress("detekt.UseDataClass")
private class SyntheticIdentity(val keys: KeyPair, val certificate: X509Certificate)

private fun readIdentity(file: File): SyntheticIdentity {
    val store = KeyStore.getInstance("PKCS12")
    val password = TEST_IDENTITY_PASSWORD.toCharArray()
    file.inputStream().use { store.load(it, password) }
    val entry = store.getEntry(TEST_IDENTITY_ALIAS, KeyStore.PasswordProtection(password))
    check(entry is KeyStore.PrivateKeyEntry)
    val certificate = entry.certificate
    check(certificate is X509Certificate)
    return SyntheticIdentity(KeyPair(certificate.publicKey, entry.privateKey), certificate)
}

private fun readCertificate(file: File): X509Certificate =
    file.inputStream().use { input ->
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(input)
        check(certificate is X509Certificate)
        certificate
    }

private class SigningCases(
    private val source: OpcPackage,
    private val output: File,
    private val signer: SyntheticIdentity,
) {
    private val creator = OpcPackageSignatureCreator()

    suspend fun checkMatchingCertificate() {
        val options =
            OpcPackageSigningOptions(
                partNames = contentParts,
                claimedTime = signer.certificate.notBefore.toInstant(),
                certificate = signer.certificate,
            )
        val created = create(options)
        val packageValue = OpcPackageVerifier().open(created.file)
        val candidate = packageValue.signatures().single()
        check(candidate.partName == created.signaturePartName)
        val result = packageValue.verifyEmbeddedCertificate(candidate)
        check(result.integrity == XmlSignatureCheckState.VALID)
        val verified = checkNotNull(result.content)
        val der = checkNotNull(verified.copySignerCertificateDer())
        check(der.contentEquals(signer.certificate.encoded))
        val references = verified.verifiedReferences()
        check(references.map { it.partName } == contentParts)
        check(references.all { it.coverage == OpcPartCoverage.WHOLE_PART })
        val alpha = checkNotNull(verified.copyWholePart(contentParts.first()))
        check(alpha.decodeToString().contains("<!--alpha-->"))
    }

    suspend fun checkRejected(options: OpcPackageSigningOptions) {
        val before = checkNotNull(output.list()).toSet()
        try {
            create(options)
            error("Expected an OPC signing option rejection.")
        } catch (failure: OpcPackageSigningException) {
            check(failure.reason == OpcPackageSigningRejection.SIGNING_REJECTED)
        }
        check(checkNotNull(output.list()).toSet() == before)
    }

    private suspend fun create(options: OpcPackageSigningOptions) =
        creator.create(
            source = source,
            outputDirectory = output,
            privateKey = signer.keys.private,
            publicKey = signer.keys.public,
            options = options,
        )
}

private suspend fun verifyIndependent(verifier: OpcPackageVerifier, fixture: File, key: PublicKey) {
    val packageValue = verifier.open(fixture)
    val result = packageValue.verify(packageValue.signatures().single(), key)
    check(result.integrity == XmlSignatureCheckState.VALID) {
        "Independent OPC verification failed: ${result.rejection?.name.orEmpty()}"
    }
    val verified = checkNotNull(result.content)
    val references = verified.verifiedReferences()
    check(references.map { it.partName } == contentParts)
    check(references.all { it.coverage == OpcPartCoverage.CANONICAL_XML })
    check(references.all { verified.copyWholePart(it.partName) == null })
}
