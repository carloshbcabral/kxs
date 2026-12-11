package kotlinxmlsigner.verification.manifest

import java.io.File
import kotlinx.coroutines.runBlocking

/** Runs both public same-document Manifest matrices against the pinned synthetic inputs. */
internal object PublicManifestProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val (fixtures, output) = arguments.also { check(it.size == ARGUMENT_COUNT) }
        val fixtureRoot = File(fixtures)
        check(fixtureRoot.isDirectory)
        check(File(output).mkdir())
        check(manifestCases { File(fixtureRoot, it).readBytes() } == verificationCases)
        check(runManifestCreationCases() == creationCases)
        repeat(verificationCases.size + creationCases.size) { index ->
            val identifier = (index + 1).toString().padStart(CASE_DIGITS, '0')
            System.out.println("PASS MNF$identifier")
        }
    }
}

private const val ARGUMENT_COUNT = 2
private const val CASE_DIGITS = 3

private val verificationCases =
    listOf(
        "typed",
        "typed-leaf-changed",
        "untyped",
        "untyped-leaf-changed",
        "nested",
        "nested-leaf-changed",
        "depth-limit",
        "reference-limit",
        "manifest-does-not-issue-transitive-witness",
        "failed-direct-digest-prevents-manifest-traversal",
        "shared-selection-budget",
    )

private val creationCases =
    listOf(
        "direct",
        "nested",
        "shared",
        "ecdsa",
        "cycle",
        "missing",
        "duplicate-definition",
        "reserved-id",
        "unregistered-generated-id",
        "depth",
        "edge-count",
        "generated-uri-prefix-limit",
        "generated-id-value-limit",
    )
