package kotlinxmlsigner.qualification.as4.transport

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.qualification.as4.bridge.As4AndroidProbe

private const val MANIFEST_COLUMNS = 4
private val selectedCases =
    listOf(
        "AS4001",
        "AS4002",
        "AS4003",
        "AS4004",
        "AS4005",
        "AS4006",
        "AS4007",
        "AS4008",
        "AS4009",
        "AS4010",
        "AS4013",
    )

internal object OrdinaryMultipartReplay {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 1)
        val fixtures = Path.of(arguments.single())
        val signer = Files.readAllBytes(fixtures.resolve("signer.der"))
        val rows = Files.readAllLines(fixtures.resolve("cases.tsv")).map { it.split('\t') }
        check(rows.all { it.size == MANIFEST_COLUMNS })
        check(rows.map { it.first() }.distinct().size == rows.size)
        val rowsById = rows.associateBy { it.first() }
        for (id in selectedCases) {
            val (contentType, policy, expected) = rowsById.getValue(id).drop(1)
            val result =
                As4AndroidProbe.observe(
                    certificateDer = signer,
                    received = Files.readAllBytes(fixtures.resolve("$id.dat")),
                    contentType = contentType.takeIf(String::isNotEmpty),
                    mediaPolicy = policy,
                )
            check(result == expected) { "$id differs from the pinned observation." }
            System.out.println("PASS $id")
        }
    }
}
