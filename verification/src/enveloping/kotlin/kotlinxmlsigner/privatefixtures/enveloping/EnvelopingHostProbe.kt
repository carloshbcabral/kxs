package kotlinxmlsigner.privatefixtures.enveloping

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.PublicKey
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.privatefixtures.ecengine.PairedFixtureKeys
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

/** Host-only adapter over the shared cases and existing bounded synthetic-key loader. */
internal object EnvelopingHostProbe {
    private const val ARGUMENTS: Int = 3
    private const val CASES: Int = 92

    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == ARGUMENTS)
        val assets = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        check(Files.isDirectory(assets) && !Files.exists(output))
        Files.createDirectory(output)
        System.setProperty("kxs.ecengine.pairedFixtureRoot", arguments[2])
        val keys = expectedKeyUses.associateWith { role ->
            val parts = role.split('_')
            PairedFixtureKeys.next(algorithm = parts[0], bits = parts[1].toInt())
        }
        val records = linkedMapOf<String, String>()
        Files.newBufferedWriter(output.resolve("observations.tsv"), StandardCharsets.UTF_8).use {
            writer ->
            val fixture =
                EnvelopingFixture(
                    keys = { role -> checkNotNull(keys[role]) },
                    asset = { name ->
                        Files.readString(assets.resolve(name), StandardCharsets.UTF_8)
                    },
                    record = { id, observation ->
                        check(records.put(id, observation) == null)
                        writer.write("$id\t$observation")
                        writer.newLine()
                        writer.flush()
                    },
                    capture = { id, xml, key ->
                        capture(output = output, id = id, xml = xml, key = key)
                    },
                )
            EnvelopingCases.run(fixture)
        }
        val expected =
            (1..CASES).map { "EE" + it.toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0') }.toSet()
        check(records.keys == expected)
        check(records["EE092"] == "NEX_ANDROID_KEYSTORE")
        check(records.values.count { it.startsWith("NEX_") } == 1)
        PairedFixtureKeys.writeUsage(output.resolve("paired-key-usage.tsv"))
        Files.writeString(
            output.resolve("summary.txt"),
            """
            scope=HOST
            completed=true
            rows=92
            executed=91
            notExecuted=1
            originalCaptures=20
            """
                .trimIndent() + "\n",
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
    }

    private fun capture(output: Path, id: String, xml: String, key: PublicKey): Unit {
        val directory = output.resolve(id)
        Files.createDirectory(directory)
        Files.writeString(
            directory.resolve("document.xml"),
            xml,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        Files.write(
            directory.resolve("public-key.x509"),
            key.encoded,
            StandardOpenOption.CREATE_NEW,
        )
    }
}
