package kotlinxmlsigner.verification.coverage

import java.io.File
import java.util.zip.ZipFile

private const val CLASS_SUFFIX: String = ".class"
private const val VERSIONS: String = "META-INF/versions/"
private const val FIRST_MULTI_RELEASE: Int = 9
private const val MAX_ENTRIES: Int = 65_536
private const val MAX_METADATA: Int = 4 * 1_024 * 1_024
private val moduleName: Regex = Regex("""META-INF/[^/]+\.kotlin_module""")

/** Gradle checks classfile internal names. CoverageIdentity checks every packaged class byte. */
internal class KmpProductBinaries(private val packages: Set<String>) {
    fun collect(classes: File, jar: File, dependencies: List<File>): Map<String, String> {
        val files = productFiles(classes)
        val metadata = files.keys.single { moduleName.matches(it) }
        val result = linkedMapOf<String, String>()
        for ((relative, file) in files) {
            if (relative == metadata) continue
            check(
                relative.endsWith(CLASS_SUFFIX) && relative.substringBeforeLast('/') in packages,
            ) {
                "KMP class has no product source package at $relative."
            }
            result["class.$relative"] = coverageHash(file)
        }
        check(result.isNotEmpty()) { "Empty KMP JVM class inventory." }
        verifyMetadata(jar, metadata, files.getValue(metadata))
        val owners = mutableMapOf<String, File>()
        for ((index, dependency) in dependencies.withIndex()) {
            check(dependency.extension == "jar" && dependency != jar) {
                "Unexpected KMP JVM runtime dependency."
            }
            inspect(dependency, owners)
            result["dependency.$index"] = dependency.invariantSeparatorsPath
            result["dependencySha256.$index"] = coverageHash(dependency)
        }
        return result
    }

    private fun verifyMetadata(jar: File, name: String, metadata: File) {
        ZipFile(jar).use { archive ->
            val files = entryNames(archive).filterNot { it.endsWith(CLASS_SUFFIX) }
            check(files.toSet() == setOf("META-INF/MANIFEST.MF", name)) {
                "Unexpected product archive metadata."
            }
            val entry = archive.getEntry(name)
            check(entry.size == metadata.length() && entry.size <= MAX_METADATA) {
                "Unexpected KMP module metadata length."
            }
            val bytes = archive.getInputStream(entry).use { it.readNBytes(MAX_METADATA + 1) }
            check(bytes.contentEquals(metadata.readBytes())) {
                "Staged KMP module metadata differs from the product JAR."
            }
        }
    }

    private fun inspect(dependency: File, owners: MutableMap<String, File>) {
        ZipFile(dependency).use { archive ->
            val classes = entryNames(archive).filter { it.endsWith(CLASS_SUFFIX) }
            check(classes.isNotEmpty()) { "KMP dependency contains no classes." }
            for (entry in classes) {
                val name = logicalName(entry)
                if (name == "module-info.class") continue
                check(!name.startsWith("kotlinxmlsigner/")) {
                    "KMP dependency defines a product class at $name."
                }
                // Multiple versions may coexist only in a single archive.
                val previous = owners.putIfAbsent(name, dependency)
                check(previous == null || previous == dependency) {
                    "Multiple KMP runtime dependencies define $name."
                }
            }
        }
    }

    private fun logicalName(entry: String): String {
        if (!entry.startsWith(VERSIONS)) return entry
        val versioned = entry.removePrefix(VERSIONS)
        val version = versioned.substringBefore('/')
        val number = checkNotNull(version.toIntOrNull()) { "Invalid KMP dependency class version." }
        check(number >= FIRST_MULTI_RELEASE && version == number.toString()) {
            "Noncanonical KMP dependency class version."
        }
        return versioned.substringAfter('/')
    }

    private fun entryNames(archive: ZipFile): List<String> {
        check(archive.size() in 1..MAX_ENTRIES) { "Unexpected KMP JAR entry count." }
        val names = mutableSetOf<String>()
        val files = mutableListOf<String>()
        for (entry in archive.entries().asSequence()) {
            val name = entry.name.removeSuffix("/")
            check(name.none { it == '\\' || it == ':' || it.isISOControl() }) {
                "Invalid KMP JAR path."
            }
            check(name.split('/').all { it.isNotEmpty() && it != "." && it != ".." }) {
                "Noncanonical KMP JAR path."
            }
            check(names.add(name)) { "Duplicate KMP JAR entry." }
            if (!entry.isDirectory) files.add(name)
        }
        return files
    }
}
