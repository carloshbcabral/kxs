package kotlinxmlsigner.verification.coverage

import java.io.File

private const val CORE_PACKAGE: String = "kotlinxmlsigner/"
private const val EVIDENCE_PACKAGE: String = "kotlinxmlsigner/evidence/"
private val sourceName: Regex =
    Regex("""kotlinxmlsigner/(?:[a-z][a-zA-Z0-9]*/)*[A-Za-z_][A-Za-z0-9_]*\.kt""")
private val excludedPackages: Set<String> =
    setOf("test", "tests", "tool", "tools", "verification", "qualification", "vendor")

internal class KmpProductSources(private val repo: File, private val output: File) {
    fun collect(compiled: List<File>, originals: List<File>): Map<String, File> {
        val portable = productFiles(output.resolve("generated/portable/kotlin"))
        verifyOriginals(portable, originals.toSet())
        val roots =
            listOf(
                productFiles(repo.resolve("core/src/commonMain/kotlin")),
                productFiles(repo.resolve("core/src/xmlFoundation/kotlin")),
                productFiles(repo.resolve("core/src/jvmAndAndroidMain/kotlin")),
                portable,
            )
        val sources = sortedMapOf<String, File>()
        for (root in roots) {
            for ((relative, source) in root) {
                check(sources.putIfAbsent(relative, source) == null) {
                    "Multiple KMP source owners for $relative."
                }
                verifyPackage(relative, source)
            }
        }
        check(sources.values.toSet() == compiled.toSet()) {
            "KMP compiler sources differ from the complete JVM source trees."
        }
        return sources
    }

    private fun verifyOriginals(portable: Map<String, File>, originals: Set<File>) {
        val core = repo.resolve("core/src/main/kotlin")
        val evidence = repo.resolve("evidence-core/src/main/kotlin")
        val expected = mutableSetOf<File>()
        for ((relative, staged) in portable) {
            check(relative.startsWith(CORE_PACKAGE)) { "Unexpected portable source path." }
            val root = if (relative.startsWith(EVIDENCE_PACKAGE)) evidence else core
            val original = root.resolve(relative)
            expected.add(original)
            check(original in originals && coverageHash(original) == coverageHash(staged)) {
                "KMP portable source differs from its Sync origin at $relative."
            }
        }
        check(expected == originals) { "Unexpected KMP Sync origin." }
    }

    private fun verifyPackage(relative: String, source: File) {
        check(sourceName.matches(relative) && relative.split('/').none { it in excludedPackages }) {
            "Unexpected KMP product source $relative."
        }
        val name = relative.substringBeforeLast('/').replace(oldChar = '/', newChar = '.')
        val declaration = source.bufferedReader().use { it.readLine() }
        check(declaration == "package $name") { "KMP package differs from $relative." }
    }
}
