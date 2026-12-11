package kotlinxmlsigner.verification.odf

import java.io.File
import java.security.PublicKey
import java.security.cert.CertificateFactory
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OdfPackageVerification
import kotlinxmlsigner.OdfPackageVerification.PackageRejected
import kotlinxmlsigner.OdfPackageVerification.SignatureRejected
import kotlinxmlsigner.OdfPackageVerifier

internal object OdfPublicConformanceCoverage {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(::File).iterator()
        val admission = paths.next()
        val signed = paths.next()
        val signer = paths.next()
        val alternate = paths.next()
        check(!paths.hasNext())
        val cases = PublicCases(readOdfKey(signer))
        cases.verify(admission, packageIdentity)
        cases.verify(admission, mediaType)
        cases.verify(admission, metadata)
        cases.verify(signed, signatureScope)
        PublicCases(readOdfKey(alternate))
            .verify(
                signed,
                listOf("exact" to SignatureRejected.SIGNATURE_MISMATCH),
            )
    }
}

internal fun readOdfKey(certificate: File): PublicKey =
    certificate.inputStream().use { input ->
        CertificateFactory.getInstance("X.509").generateCertificate(input).publicKey
    }

private class PublicCases(private val key: PublicKey) {
    private val verifier = OdfPackageVerifier()

    suspend fun verify(directory: File, expectations: List<Pair<String, OdfPackageVerification>>) {
        for ((fixture, expected) in expectations) {
            val actual = verifier.verify(File(directory, "$fixture.odt"), key)
            check(actual == expected) { "$fixture expected $expected, observed $actual" }
            System.out.println("PASS $fixture $expected")
        }
    }
}

private val packageIdentity =
    listOf(
        "case-sensitive" to SignatureRejected.MISSING_SIGNATURE,
        "unsigned" to SignatureRejected.MISSING_SIGNATURE,
        "without-media" to SignatureRejected.MISSING_SIGNATURE,
        "subdirectory" to SignatureRejected.MISSING_SIGNATURE,
        "listed-signature" to SignatureRejected.MISSING_SIGNATURE,
        "utf16" to SignatureRejected.MISSING_SIGNATURE,
    )

private val mediaType =
    listOf(
        "root-mismatch" to PackageRejected.MIMETYPE_MISMATCH,
        "missing-root" to PackageRejected.MIMETYPE_MISMATCH,
        "missing-mimetype" to PackageRejected.MIMETYPE_MISMATCH,
        "compressed-mime" to PackageRejected.INVALID_MIMETYPE,
        "moved-mime" to PackageRejected.INVALID_MIMETYPE,
        "mime-extra" to PackageRejected.INVALID_MIMETYPE,
        "mime-newline" to PackageRejected.INVALID_MIMETYPE,
    )

private val metadata =
    listOf(
        "no-manifest" to PackageRejected.MISSING_MANIFEST,
        "prior-manifest-version" to PackageRejected.UNSUPPORTED_MANIFEST_VERSION,
        "prior-signature-version" to PackageRejected.UNSUPPORTED_SIGNATURE_VERSION,
        "other-profile" to PackageRejected.UNSUPPORTED_METADATA_ENTRY,
        "declared-encryption" to PackageRejected.ENCRYPTION_UNSUPPORTED,
        "not-zip" to PackageRejected.INVALID_ARCHIVE,
    )

private val signatureScope =
    listOf(
        "subset" to SignatureRejected.INCOMPLETE_INVENTORY,
        "multiple" to SignatureRejected.MULTIPLE_SIGNATURES_UNSUPPORTED,
    )
