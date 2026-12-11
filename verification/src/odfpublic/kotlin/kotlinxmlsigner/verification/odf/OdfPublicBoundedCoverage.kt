package kotlinxmlsigner.verification.odf

import java.io.File
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.util.Collections
import java.util.zip.ZipFile
import kotlin.io.path.createTempDirectory
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OdfPackageLimits
import kotlinxmlsigner.OdfPackageVerification.Authenticated
import kotlinxmlsigner.OdfPackageVerification.PackageRejected
import kotlinxmlsigner.OdfPackageVerification.SignatureRejected
import kotlinxmlsigner.OdfPackageVerifier

private const val MANIFEST = "META-INF/manifest.xml"
private const val CONTENT = "content.xml"
private const val BINARY = "Pictures/clip.bin"
private const val SIGNATURE = "META-INF/documentsignatures.xml"
private const val EXCLUSIVE_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
private const val POSITIVE_PATH_COUNT = 5

internal object OdfPublicBoundedCoverage {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.drop(1).map(::File)
        when (args.firstOrNull()) {
            "positive" -> {
                require(paths.size == POSITIVE_PATH_COUNT)
                val inputs = paths.iterator()
                val certificate = inputs.next()
                val exact = inputs.next()
                val cases = Cases(exact = exact, key = readKey(certificate))
                val scratch = createTempDirectory("kxs-odf-positive-").toFile()
                try {
                    cases.exactEvidence(scratch)
                    cases.canonicalEvidence(
                        canonical = inputs.next(),
                        canonicalRevised = inputs.next(),
                        exactRevised = inputs.next(),
                    )
                } finally {
                    check(scratch.deleteRecursively()) { "Owned ODF scratch directory remains." }
                }
            }
            "bounds" -> {
                require(paths.size == 2)
                val (certificate, exact) = paths
                val cases = Cases(exact = exact, key = readKey(certificate))
                cases.configuredBounds()
                cases.cancelVerification()
            }
            else -> {
                error("Unknown bounded ODF workload.")
            }
        }
    }
}

private class Cases(private val exact: File, private val key: PublicKey) {
    private val verifier = OdfPackageVerifier()

    suspend fun exactEvidence(scratch: File) {
        val owned = exact.copyTo(File(scratch, "owned.odt"))
        val baseline =
            ZipFile(exact).use { zip ->
                zip.getInputStream(zip.getEntry(BINARY)).use { it.readBytes() }
            }
        val checked = verifier.verify(file = owned, key = key)
        check(checked is Authenticated)
        check(checked.mediaType == "application/vnd.oasis.opendocument.text")
        val expectedNames = listOf("mimetype", MANIFEST, CONTENT, BINARY)
        check(checked.members.map { it.name } == expectedNames)
        check(checked.members.all { it.canonicalizationUri == null })
        check(checked.copyExactMember(BINARY)?.contentEquals(baseline) == true)
        check(checked.copyExactMember(SIGNATURE) == null)
        check(checked.copyExactMember("./$BINARY") == null)
        check(checked.copyExactMember("pictures/clip.bin") == null)
        System.out.println(
            "PASS public success covers exactly the expected file inventory and octets",
        )

        val returned = checkNotNull(checked.copyExactMember(BINARY))
        returned[0] = returned[0].inc()
        owned.writeText("Ordinary caller edit after verification.")
        check(checked.copyExactMember(BINARY)?.contentEquals(baseline) == true)
        val mutation = runCatching { Collections.swap(checked.members, 0, 1) }
        check(mutation.exceptionOrNull() is UnsupportedOperationException)
        check(checked.members.map { it.name } == expectedNames)
        System.out.println(
            "PASS authenticated evidence owns immutable results independent of the source",
        )
    }

    suspend fun canonicalEvidence(canonical: File, canonicalRevised: File, exactRevised: File) {
        for (fixture in listOf(canonical, canonicalRevised)) {
            val checked = verifier.verify(file = fixture, key = key)
            check(checked is Authenticated)
            check(
                checked.members.single { it.name == CONTENT }.canonicalizationUri == EXCLUSIVE_C14N,
            )
            check(checked.copyExactMember(CONTENT) == null)
            checkNotNull(checked.copyExactMember(BINARY))
        }
        check(verifier.verify(exactRevised, key) == SignatureRejected.MEMBER_DIGEST_MISMATCH)
        System.out.println(
            "PASS canonical XML retains the transform URI and never exposes raw bytes as verified",
        )
    }

    suspend fun configuredBounds() {
        check(
            OdfPackageVerifier(OdfPackageLimits(maxArchiveBytes = 1)).verify(exact, key) ==
                PackageRejected.WIRE_LIMIT,
        )
        check(
            OdfPackageVerifier(OdfPackageLimits(maxEntries = 1)).verify(exact, key) ==
                PackageRejected.ENTRY_LIMIT,
        )
        check(
            OdfPackageVerifier(OdfPackageLimits(maxPartBytes = 1)).verify(exact, key) ==
                PackageRejected.PART_LIMIT,
        )
        check(
            OdfPackageVerifier(OdfPackageLimits(maxExpandedBytes = 1)).verify(exact, key) ==
                PackageRejected.TOTAL_LIMIT,
        )
        System.out.println("PASS ordinary signed ODF observes each configured admission bound")
    }

    suspend fun cancelVerification(): Unit = coroutineScope {
        var hasEntered = false
        var hasReturned = false
        val cancelled =
            launch(start = CoroutineStart.UNDISPATCHED) {
                cancel()
                hasEntered = true
                verifier.verify(exact, key)
                hasReturned = true
            }
        cancelled.join()
        check(hasEntered && !hasReturned && cancelled.isCancelled)
        System.out.println("PASS cancelled public callers receive cancellation")
    }
}

private fun readKey(file: File): PublicKey =
    file.inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it).publicKey
    }
