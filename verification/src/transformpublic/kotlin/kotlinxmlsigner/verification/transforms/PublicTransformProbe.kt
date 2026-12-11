package kotlinxmlsigner.verification.transforms

import java.io.File
import java.io.InputStream
import kotlinx.coroutines.runBlocking

/** Runs the public signed-reference transform contract against the packaged core. */
internal object PublicTransformProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        val assets = TransformFixtureFiles(File(arguments.single()))
        val results =
            runFilter2(assets) +
                runClassicXPath(assets) +
                runBase64(assets) +
                runPublicEdge(assets) +
                runHereFilter2(assets)
        check(results.size == CASE_COUNT)
        results.forEachIndexed { index, observation ->
            check(observation.startsWith(PASS_PREFIX))
            val id = "TRN" + (index + 1).toString().padStart(ID_WIDTH, '0')
            System.out.println("$PASS_PREFIX$id\t" + observation.removePrefix(PASS_PREFIX))
        }
    }
}

internal class TransformFixtureFiles(private val root: File) {
    fun open(relative: String): InputStream = root.resolve(relative).inputStream()
}

private const val CASE_COUNT = 18
private const val ID_WIDTH = 3
private const val PASS_PREFIX = "PASS "
