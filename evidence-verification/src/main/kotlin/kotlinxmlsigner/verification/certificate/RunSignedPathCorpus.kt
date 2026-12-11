package kotlinxmlsigner.verification.certificate

import java.io.DataInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking

private const val MANIFEST_LIMIT = 65_536
private const val ARTIFACT_LIMIT = 32_768
private const val SIGNED_MEMBER_COUNT = 27
private const val MANIFEST_COLUMNS = 3

/** Host adapter for the shared suspend probe and the pinned synthetic public corpus. */
internal object RunSignedPathCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.contentEquals(arrayOf("--case-manifest"))) {
            System.out.println(
                OfflinePathSignedCases.all().joinToString("\n") { case ->
                    listOf(
                            case.id,
                            case.signer,
                            case.path.joinToString(","),
                            case.anchor,
                            "2026-06-01T00:00:00Z",
                            case.expected.name,
                            "NEX",
                        )
                        .joinToString("\t")
                },
            )
        } else {
            runPublicPathCorpus(
                arguments = arguments,
                memberCount = SIGNED_MEMBER_COUNT,
                memberLimit = ARTIFACT_LIMIT,
                run = ::runOfflinePathSignedProbe,
            )
        }
    }
}

internal suspend fun runPublicPathCorpus(
    arguments: Array<String>,
    memberCount: Int,
    memberLimit: Int,
    run: suspend (Map<String, ByteArray>) -> String,
) {
    require(arguments.size == 2) {
        "Supply a public corpus directory and its frozen manifest SHA256."
    }
    val root = Path.of(arguments[0]).toAbsolutePath().normalize()
    val expected = arguments[1]
    require(expected.matches(Regex("[0-9a-f]{64}"))) { "Invalid frozen manifest hash." }
    val corpus =
        loadCorpus(
            root = root,
            expectedManifest = expected,
            memberCount = memberCount,
            memberLimit = memberLimit,
        )
    val report = run(corpus)
    System.out.println(report)
    check(report.startsWith("""{"completed":true,"allExecutedPassed":true,""")) {
        "A frozen certification path case failed."
    }
}

internal fun loadCorpus(
    root: Path,
    expectedManifest: String,
    memberCount: Int,
    memberLimit: Int,
): Map<String, ByteArray> {
    val bytes = boundedFile(root.resolve("PUBLIC-CORPUS.tsv"), MANIFEST_LIMIT)
    check(hash(bytes) == expectedManifest) {
        "Public corpus manifest differs from the frozen pin."
    }
    val lines =
        bytes
            .decodeToString(throwOnInvalidSequence = true)
            .lineSequence()
            .filter { it.isNotEmpty() }
            .toList()
    check(lines.firstOrNull() == "id\tbytes\tsha256") {
        "Public corpus manifest schema differs."
    }
    val rows = lines.drop(1)
    check(rows.size == memberCount) { "Public corpus membership differs." }
    val result = linkedMapOf<String, ByteArray>()
    for (row in rows) {
        val fields = row.split('\t')
        check(fields.size == MANIFEST_COLUMNS) { "Public corpus manifest row differs." }
        val id = fields[0]
        require(id.matches(Regex("[A-Z0-9_]+\\.(der|response)"))) {
            "Unsafe public corpus member."
        }
        val size = fields[1].toInt()
        require(size in 1..memberLimit) { "Public artifact declared size exceeded." }
        val path = root.resolve(id).normalize()
        check(path.startsWith(root) && !Files.isSymbolicLink(path)) {
            "Public artifact path escaped its root."
        }
        val artifact = boundedFile(path, memberLimit)
        check(artifact.size == size && hash(artifact) == fields[2]) {
            "Public artifact differs from its frozen pin."
        }
        check(result.put(id, artifact) == null) { "Duplicate public artifact member." }
    }
    return result
}

private fun boundedFile(path: Path, limit: Int): ByteArray {
    check(!Files.isSymbolicLink(path)) { "Symbolic public artifact is not accepted." }
    val size = Files.size(path)
    require(size in 1..limit.toLong()) {
        "Public artifact size is outside the declared ceiling."
    }
    val bytes = ByteArray(size.toInt())
    DataInputStream(Files.newInputStream(path)).use { stream ->
        stream.readFully(bytes)
        check(stream.read() == -1) { "Public artifact grew during bounded reading." }
    }
    return bytes
}

private fun hash(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
