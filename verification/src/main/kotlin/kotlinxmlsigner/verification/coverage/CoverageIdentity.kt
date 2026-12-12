package kotlinxmlsigner.verification.coverage

import java.io.File
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipFile

private const val VENDOR_SCOPE: String = "vendor"
private const val CORE_SCOPE: String = "core"
private const val COVERAGE_CLASS_SUFFIX: String = ".class"
private const val CORE_JAR_ENTRY_LIMIT: Int = 4_096
private const val CORE_CLASS_BYTE_LIMIT: Int = 4 * 1_024 * 1_024

internal fun coverageHash(file: File): String = coverageBytesHash(file.readBytes())

private fun coverageBytesHash(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

/** Strict generated records: no escapes, duplicate keys, empty fields or implicit coercion. */
internal fun coverageRecord(file: File, schema: String): Map<String, String> {
    check(file.isFile && file.length() > 0) { "Coverage record is missing or empty." }
    val result = linkedMapOf<String, String>()
    for (line in file.readLines(Charsets.UTF_8)) {
        val separator = line.indexOf('=')
        check(separator > 0 && separator < line.lastIndex) { "Malformed coverage record." }
        val key = line.substring(startIndex = 0, endIndex = separator)
        val value = line.substring(separator + 1)
        check(result.putIfAbsent(key, value) == null) { "Duplicate coverage record key." }
    }
    check(result["schema"] == schema) { "Unexpected coverage record schema." }
    return result
}

internal const val KMP_JVM_SCOPE: String = "kmpJvm"

internal class CoverageIdentity(val file: File, kmpInventory: Map<String, String>? = null) {
    val fields: Map<String, String> = coverageRecord(file, "coverage-identity-v1")
    val kind: String = fields.getValue("kind")
    val classRoot: File = File(fields.getValue("classRoot"))
    val sourceRoot: File = File(fields.getValue("sourceRoot"))
    val classHashes: Map<String, String> = entries("class.")
    private val sourceHashes: Map<String, String> = entries("source.")

    init {
        if (kmpInventory == null) {
            check(kind in setOf(CORE_SCOPE, "evidence", VENDOR_SCOPE)) {
                "Unexpected measured runtime scope."
            }
        } else {
            check(kind == KMP_JVM_SCOPE && fields == kmpInventory) {
                "KMP identity differs from the compiled product."
            }
        }
        check(classHashes.isNotEmpty() && sourceHashes.isNotEmpty()) { "Empty measured scope." }
        check(classHashes.keys.all { it.endsWith(COVERAGE_CLASS_SUFFIX) }) {
            "Invalid class scope."
        }
        check(sourceHashes.keys.all { it.endsWith(".kt") }) { "Invalid source scope." }
        if (kind != VENDOR_SCOPE) {
            check(
                (classHashes.keys + sourceHashes.keys).all(::isOwnedModulePath),
            ) {
                "Non-runtime input entered the selected owned-module scope."
            }
        }
        verifyTree(listOf(classRoot), classHashes, "class")
        verifyTree(listOf(sourceRoot), sourceHashes, "kt")
        verifyCoreRuntimeJar()
        fields["runtimeRoot"]?.let { runtime ->
            for ((relative, hash) in classHashes) {
                check(coverageHash(inside(File(runtime), relative)) == hash) {
                    "Runtime class bytes differ from measured class bytes."
                }
            }
        }
        if (kind != KMP_JVM_SCOPE) verifyRuntimeSources()
        if (kind == VENDOR_SCOPE) verifyVendor()
    }

    private fun verifyRuntimeSources() {
        if (kind == CORE_SCOPE) {
            val roots =
                listOf("runtimeSourceRoot", "runtimeFoundationRoot").map { key ->
                    File(checkNotNull(fields[key]) { "Missing core source root $key." })
                }
            verifyTree(roots, sourceHashes, "kt")
        } else {
            val runtime = checkNotNull(fields["runtimeSourceRoot"]) { "Missing source root." }
            for ((relative, hash) in sourceHashes) {
                check(coverageHash(inside(File(runtime), relative)) == hash) {
                    "Current runtime source differs from the measured source."
                }
            }
        }
    }

    fun verifyReceipts(receipts: List<File>): List<File> {
        check(receipts.isNotEmpty()) { "No coverage executions were supplied." }
        check(receipts.map { it.canonicalPath }.distinct().size == receipts.size) {
            "Duplicate coverage receipts."
        }
        val labels = mutableSetOf<String>()
        val binaries = mutableSetOf<String>()
        return receipts.map { receipt ->
            val record = coverageRecord(receipt, "coverage-receipt-v1")
            check(labels.add(record.getValue("corpus"))) { "Duplicate coverage corpus." }
            check(record.getValue("identity") == coverageHash(file)) {
                "Execution is bound to a different source/class identity."
            }
            val data = File(record.getValue("data"))
            val log = File(record.getValue("log"))
            check(binaries.add(data.canonicalPath)) { "Duplicate coverage data file." }
            check(data.isFile && data.length() > 0 && coverageHash(data) == record["dataSha256"]) {
                "Coverage data is missing, empty or differs from its execution receipt."
            }
            check(log.isFile && coverageHash(log) == record["logSha256"]) {
                "Coverage log differs from its execution receipt."
            }
            check(!coverageWarning.containsMatchIn(log.readText())) {
                "A coverage execution emitted a blocking warning."
            }
            data
        }
    }

    private fun verifyCoreRuntimeJar() {
        if (kind !in setOf(CORE_SCOPE, KMP_JVM_SCOPE)) return
        check("runtimeRoot" !in fields) { "Core runtime must be the original product JAR." }
        val jar = File(fields.getValue("runtimeJar"))
        check(jar.isFile && coverageHash(jar) == fields.getValue("runtimeJarSha256")) {
            "Core runtime JAR differs from measured identity."
        }
        ZipFile(jar).use { archive ->
            val entries = archive.entries().asSequence().take(CORE_JAR_ENTRY_LIMIT + 1).toList()
            check(entries.size <= CORE_JAR_ENTRY_LIMIT) { "Core runtime JAR entry limit exceeded." }
            val names = mutableSetOf<String>()
            for (entry in entries) {
                val name = entry.name
                check(
                    name.isNotEmpty() &&
                        !name.startsWith('/') &&
                        !name.contains('\\') &&
                        !name.contains(':') &&
                        ".." !in name.split('/') &&
                        names.add(name),
                ) {
                    "Core runtime JAR contains an unsafe or duplicate entry."
                }
            }
            val classes = entries.filter {
                !it.isDirectory && it.name.endsWith(COVERAGE_CLASS_SUFFIX)
            }
            check(classes.map { it.name }.toSet() == classHashes.keys) {
                "Core runtime JAR class scope differs from measured identity."
            }
            for (entry in classes) {
                check(entry.size in 1..CORE_CLASS_BYTE_LIMIT.toLong()) {
                    "Core runtime class size is outside guard bounds."
                }
                val bytes =
                    archive.getInputStream(entry).use {
                        it.readNBytes(CORE_CLASS_BYTE_LIMIT + 1)
                    }
                check(bytes.isNotEmpty() && bytes.size <= CORE_CLASS_BYTE_LIMIT) {
                    "Core runtime class size is outside guard bounds."
                }
                check(coverageBytesHash(bytes) == classHashes.getValue(entry.name)) {
                    "Core runtime JAR class payload differs from measured identity."
                }
            }
        }
    }

    private fun entries(prefix: String): Map<String, String> =
        fields.filterKeys { it.startsWith(prefix) }.mapKeys { it.key.removePrefix(prefix) }

    private fun isOwnedModulePath(relative: String): Boolean =
        if (kind == "evidence") {
            relative.startsWith("kotlinxmlsigner/evidence/")
        } else {
            relative.startsWith("kotlinxmlsigner/") &&
                !relative.startsWith("kotlinxmlsigner/verification/") &&
                (kind == KMP_JVM_SCOPE || !relative.startsWith("kotlinxmlsigner/evidence/"))
        }

    private fun verifyVendor() {
        check(classHashes.size == VENDOR_CLOSURE_SIZE) { "Expected eight physical parser classes." }
        check(
            classHashes.keys.all { relative ->
                relative == "nl/adaptivity/xmlutil/core/KtXmlReader.class" ||
                    relative.startsWith("nl/adaptivity/xmlutil/core/KtXmlReader$")
            },
        ) {
            "Unexpected maintained parser class."
        }
        val source = inside(sourceRoot, "nl/adaptivity/xmlutil/core/KtXmlReader.kt")
        check(coverageHash(source) == PATCH_SOURCE_SHA256) { "Unreviewed parser source." }
        for (prefix in listOf("vendorJar", "patchMap")) {
            val artifact = File(fields.getValue(prefix))
            check(artifact.isFile && coverageHash(artifact) == fields.getValue(prefix + "Sha256")) {
                "Parser provenance artifact differs from measured identity."
            }
        }
        verifyJarPayloads(File(fields.getValue("vendorJar")))
    }

    private fun verifyJarPayloads(jar: File) {
        ZipFile(jar).use { archive ->
            val entries = archive.entries().asSequence().toList()
            check(entries.map { it.name }.distinct().size == entries.size) {
                "Parser JAR contains duplicate ZIP entries."
            }
            val base = "nl/adaptivity/xmlutil/core/KtXmlReader"
            val closure = entries.filter { entry ->
                entry.name == "$base.class" ||
                    (entry.name.startsWith(base + "$") &&
                        entry.name.endsWith(COVERAGE_CLASS_SUFFIX))
            }
            check(
                closure.size == VENDOR_CLOSURE_SIZE &&
                    closure.map { it.name }.toSet() == classHashes.keys,
            ) {
                "Parser JAR replacement closure differs from measured classes."
            }
            for (entry in closure) {
                val hash = archive.getInputStream(entry).use { coverageBytesHash(it.readBytes()) }
                check(hash == classHashes.getValue(entry.name)) { VENDOR_PAYLOAD_REJECTION }
            }
        }
    }

    private fun verifyTree(roots: List<File>, expected: Map<String, String>, extension: String) {
        val actual = mutableMapOf<String, String>()
        for (root in roots) {
            check(root.isDirectory) { "Coverage scope directory is missing." }
            val files = root.walkTopDown().filter { it.isFile && it.extension == extension }
            val previousSize = actual.size
            for (file in files) {
                val path = file.relativeTo(root).invariantSeparatorsPath
                check(path !in actual) { "Duplicate coverage path $path." }
                actual[path] = coverageHash(inside(root, path))
            }
            check(actual.size > previousSize) { "Coverage scope directory is empty." }
        }
        check(actual == expected) { "Coverage class/source scope or content changed." }
    }

    private fun inside(root: File, relative: String): File {
        check(relative.isNotEmpty() && !File(relative).isAbsolute && ".." !in relative.split('/')) {
            "Coverage record has an invalid relative path."
        }
        val target = File(root, relative).canonicalFile
        check(target.toPath().startsWith(root.canonicalFile.toPath())) {
            "Coverage path escaped scope."
        }
        return target
    }
}

internal val coverageWarning: Regex =
    Regex("""(?i)(WARNING:|\bWARN\b|\berror:|compiler errors found during analysis)""")

internal const val VENDOR_CLOSURE_SIZE: Int = 8
internal const val PATCH_SOURCE_SHA256: String =
    "9aa5faf6daec36704653873da999acbc754d50ce255aad2070a2bb8ed0566626"
internal const val VENDOR_PAYLOAD_REJECTION: String =
    "Parser JAR class payload differs from measured class bytes."

internal val patchExecutableLines: Set<Int> =
    ("691,880,881,882,883,884,885,886,887,889,890,891,892,893,894," +
            "896,898,899,902,903,904,910,911,912,914,919,920,923,925," +
            "926,927,928,933,934,937,939,940,941,942,953,954,955,956," +
            "957,958,962,963,964,965,966,1402")
        .split(',')
        .map(String::toInt)
        .toSet()
