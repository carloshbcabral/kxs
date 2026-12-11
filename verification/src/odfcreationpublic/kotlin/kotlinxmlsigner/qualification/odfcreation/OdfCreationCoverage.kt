package kotlinxmlsigner.qualification.odfcreation

import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OdfPackageLimits
import kotlinxmlsigner.OdfPackageSignatureCreator
import kotlinxmlsigner.OdfPackageSigningException
import kotlinxmlsigner.OdfPackageSigningRejection
import kotlinxmlsigner.OdfPackageSigningRejection.ALREADY_SIGNED
import kotlinxmlsigner.OdfPackageSigningRejection.OUTPUT_IO
import kotlinxmlsigner.OdfPackageSigningRejection.SIGNING_REJECTED
import kotlinxmlsigner.OdfPackageSigningRejection.SOURCE_REJECTED
import kotlinxmlsigner.OdfPackageVerification
import kotlinxmlsigner.OdfPackageVerifier

internal fun main(arguments: Array<String>): Unit = runBlocking {
    val paths = arguments.map(::File).iterator()
    val fixtures =
        CoverageFixtures(
            standard = paths.next(),
            historical = paths.next(),
            macro = paths.next(),
        )
    val output = paths.next()
    val identity = readIdentity(paths.next())
    check(!paths.hasNext())
    check(output.isDirectory && output.listFiles().orEmpty().isEmpty())

    val creator = OdfPackageSignatureCreator()
    val standardSigned =
        checkCreation(
            creator = creator,
            source = fixtures.standard,
            output = childDirectory(output, "STANDARD"),
            identity = identity,
        )
    System.out.println("PASS ODFCR001 standard-text")
    checkCreation(
        creator = creator,
        source = fixtures.historical,
        output = childDirectory(output, "HISTORICAL"),
        identity = identity,
    )
    System.out.println("PASS ODFCR002 historical-container")

    val rejectedOutput = childDirectory(output, "REJECTIONS")
    checkRejections(
        creator = creator,
        fixtures = fixtures,
        signed = standardSigned,
        output = rejectedOutput,
        identity = identity,
    )
    checkCancellation(
        scope = this,
        source = fixtures.standard,
        output = childDirectory(output, "CANCELLATION"),
        key = identity.key,
        certificate = identity.certificate,
    )
    Files.write(output.toPath().resolve("signer.der"), identity.certificate.encoded)
}

private data class CoverageFixtures(val standard: File, val historical: File, val macro: File)

private fun childDirectory(parent: File, name: String): File =
    Files.createDirectory(parent.toPath().resolve(name)).toFile()

private suspend fun checkCreation(
    creator: OdfPackageSignatureCreator,
    source: File,
    output: File,
    identity: SigningIdentity,
): File {
    val original = source.readBytes()
    val signed =
        creator.create(
            source = source,
            outputDirectory = output,
            privateKey = identity.key,
            certificate = identity.certificate,
        )
    val verified = OdfPackageVerifier().verify(signed, identity.certificate.publicKey)
    check(verified is OdfPackageVerification.Authenticated)
    check(source.readBytes().contentEquals(original))
    check(signed.name == "signed.odt" && signed.parentFile.parentFile == output)
    check(signed.parentFile.list().orEmpty().contentEquals(arrayOf("signed.odt")))
    return signed
}

private suspend fun checkRejections(
    creator: OdfPackageSignatureCreator,
    fixtures: CoverageFixtures,
    signed: File,
    output: File,
    identity: SigningIdentity,
) {
    expectRejected(ALREADY_SIGNED, output) {
        creator.create(
            source = signed,
            outputDirectory = output,
            privateKey = identity.key,
            certificate = identity.certificate,
        )
    }
    System.out.println("PASS ODFCR003 already-signed")
    expectRejected(SIGNING_REJECTED, output) {
        creator.create(
            source = fixtures.standard,
            outputDirectory = output,
            privateKey = identity.otherKey,
            certificate = identity.certificate,
        )
    }
    System.out.println("PASS ODFCR004 mismatched-key")
    val bounded =
        OdfPackageSignatureCreator(OdfPackageLimits(maxArchiveBytes = fixtures.standard.length()))
    expectRejected(OUTPUT_IO, output) {
        bounded.create(
            source = fixtures.standard,
            outputDirectory = output,
            privateKey = identity.key,
            certificate = identity.certificate,
        )
    }
    System.out.println("PASS ODFCR005 wire-limit-cleanup")
    check(
        OdfPackageVerifier().verify(fixtures.macro, identity.certificate.publicKey) ==
            OdfPackageVerification.PackageRejected.UNSUPPORTED_METADATA_ENTRY,
    )
    expectRejected(SOURCE_REJECTED, output) {
        creator.create(
            source = fixtures.macro,
            outputDirectory = output,
            privateKey = identity.key,
            certificate = identity.certificate,
        )
    }
    System.out.println("PASS ODFCR006 macro-signature-metadata")
}

private suspend fun expectRejected(
    reason: OdfPackageSigningRejection,
    output: File,
    operation: suspend () -> File,
) {
    try {
        operation()
        error("Expected $reason")
    } catch (failure: OdfPackageSigningException) {
        check(failure.reason == reason) { "Expected $reason, received ${failure.reason}" }
        check(failure.suppressed.isEmpty())
    }
    check(output.listFiles().orEmpty().isEmpty())
}

private data class SigningIdentity(
    val key: PrivateKey,
    val otherKey: PrivateKey,
    val certificate: X509Certificate,
)

private fun readIdentity(path: File): SigningIdentity {
    val password = checkNotNull(System.getenv("KXS_ODF_TEST_PASSWORD")).toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        path.inputStream().use { store.load(it, password) }
        val key = store.getKey("signer", password)
        val otherKey = store.getKey("other", password)
        val leaf = store.getCertificate("signer")
        check(key is PrivateKey && otherKey is PrivateKey && leaf is X509Certificate)
        return SigningIdentity(key, otherKey, leaf)
    } finally {
        password.fill('\u0000')
    }
}
