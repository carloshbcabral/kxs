package kotlinxmlsigner.verification.coverage

import java.io.File
import java.nio.file.Files

private const val INPUT_SCHEMA: String = "kmp-coverage-inputs-v1"
private const val CLASS_ROOT: String = "classRoot"
private const val RUNTIME_JAR: String = "runtimeJar"

/** Derives the identity exclusively from the pinned inputs and the current product. */
internal class KmpProduct(
    private val inputs: File,
    private val inputsHash: String,
    private val scope: File,
) {
    fun inventory(prepare: Boolean): Map<String, String> {
        val fields = readInputs()
        val repo = checkedPath(fields.getValue("repo"))
        val output = repo.resolve("build/kmp/core")
        val classes = checkedPath(fields.getValue(CLASS_ROOT))
        val jar = checkedPath(fields.getValue(RUNTIME_JAR))
        check(classes == output.resolve("classes/kotlin/jvm/main")) {
            "Unexpected KMP JVM class origin."
        }
        check(jar.parentFile == output.resolve("libs") && jar.name.matches(jvmJarName)) {
            "Unexpected KMP JVM archive origin."
        }
        val compiled = fields.files("source")
        val originals = fields.files("original")
        val dependencies = fields.files("dependency")
        val headers = setOf("schema", "repo", CLASS_ROOT, RUNTIME_JAR)
        check(fields.size == headers.size + compiled.size + originals.size + dependencies.size) {
            "Unknown KMP coverage input."
        }
        val sources = KmpProductSources(repo, output).collect(compiled, originals)
        val destination = scope.resolve("sources")
        val identity =
            linkedMapOf(
                "schema" to "coverage-identity-v1",
                "kind" to KMP_JVM_SCOPE,
                CLASS_ROOT to classes.invariantSeparatorsPath,
                "sourceRoot" to destination.absoluteFile.invariantSeparatorsPath,
                RUNTIME_JAR to jar.invariantSeparatorsPath,
                "runtimeJarSha256" to coverageHash(jar),
                "inputSha256" to inputsHash,
            )
        for ((relative, source) in sources) {
            identity["source.$relative"] = coverageHash(source)
        }
        val packages = sources.keys.mapTo(mutableSetOf()) { it.substringBeforeLast('/') }
        identity.putAll(KmpProductBinaries(packages).collect(classes, jar, dependencies))
        if (prepare) {
            copySources(sources, destination)
        } else {
            check(productFiles(destination).keys == sources.keys) {
                "Unexpected source snapshot contents."
            }
        }
        check(coverageHash(inputs) == inputsHash) { "KMP coverage inputs changed." }
        return identity.toSortedMap()
    }

    private fun readInputs(): Map<String, String> {
        check(coverageHash(inputs) == inputsHash) { "Unexpected KMP coverage inputs." }
        val fields = coverageRecord(inputs, INPUT_SCHEMA)
        val text =
            fields.entries.joinToString("\n", postfix = "\n") { (key, value) -> "$key=$value" }
        check(text.encodeToByteArray().contentEquals(inputs.readBytes())) {
            "Expected UTF-8 KMP inputs with LF line endings."
        }
        return fields
    }

    private fun Map<String, String>.files(group: String): List<File> {
        val count = keys.count { it.startsWith("$group.") }
        check(count > 0) { "Missing KMP $group inputs." }
        val paths = List(count) { index -> getValue("$group.$index") }
        check(paths.zipWithNext().all { (first, second) -> first < second }) {
            "Duplicate or unordered KMP $group inputs."
        }
        return paths.map { path ->
            val file = checkedPath(path)
            check(file.isFile && file.length() > 0) { "Missing or empty KMP $group input." }
            file
        }
    }

    private fun copySources(sources: Map<String, File>, destination: File) {
        checkedPath(scope.absoluteFile.invariantSeparatorsPath)
        Files.createDirectory(destination.toPath())
        for ((relative, source) in sources) {
            val target = destination.resolve(relative)
            Files.createDirectories(target.parentFile.toPath())
            checkedPath(target.parentFile.absoluteFile.invariantSeparatorsPath)
            Files.copy(source.toPath(), target.toPath())
        }
    }
}

private val jvmJarName: Regex = Regex("""core-jvm-[^/]+\.jar""")

private fun checkedPath(value: String): File {
    val file = File(value)
    check(file.isAbsolute && file.toPath().toRealPath().toFile().invariantSeparatorsPath == value) {
        "Expected an absolute KMP input without aliases or links."
    }
    return file
}

internal fun productFiles(root: File): Map<String, File> {
    val directory = root.absoluteFile
    checkedPath(directory.invariantSeparatorsPath)
    check(directory.isDirectory) { "Missing KMP inventory directory." }
    val files = sortedMapOf<String, File>()
    Files.walk(directory.toPath()).use { paths ->
        for (path in paths) {
            check(path.toRealPath() == path) { "Linked entry in KMP inventory." }
            if (Files.isDirectory(path)) continue
            check(Files.isRegularFile(path) && Files.size(path) > 0) {
                "Invalid or empty KMP inventory entry."
            }
            val file = path.toFile()
            files[file.relativeTo(directory).invariantSeparatorsPath] = file
        }
    }
    check(files.isNotEmpty()) { "Empty KMP inventory directory." }
    return files
}
