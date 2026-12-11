package kotlinxmlsigner.laboratory.ecdsainterop

import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.Security
import org.apache.xml.security.Init

/** Independent verification of captured product XML; contains no product dependency or signing. */
public object CreationReceipts {
    /** Emits three native observations for each of 120 exact captured XML/key inputs. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == 1)
        val before = Security.getProviders().toList()
        val writer: PrintStream = System.out
        Init.init()
        parserControls()
        writer.println("PARSER_CONTROLS_PASS")
        val inputs =
            Files.readAllLines(Path.of(arguments.single()), Charsets.UTF_8).map(::creationInput)
        check(inputs.size == CREATION_FIXTURE_COUNT)
        check(inputs.map { it.id }.distinct().size == CREATION_FIXTURE_COUNT)
        for (input in inputs) {
            for (observation in creationObservations(input)) {
                writer.println(creationLine(observation))
            }
        }
        val after = Security.getProviders().toList()
        check(before.size == after.size && before.indices.all { before[it] === after[it] })
        writer.println("PROVIDERS_UNCHANGED")
    }
}

private const val CREATION_FIXTURE_COUNT: Int = 120
