package kotlinxmlsigner.privatefixtures.multireference

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

internal class MultiHostCapture(
    private val output: Path,
    private val expectedPublicKeys: Map<String, ByteArray>,
) {
    private var position = 0
    private var references = 0

    fun accept(value: MultiCapture): Unit {
        check(
            !value.isOpaque &&
                position < MultiCapturePlan.ids.size &&
                value.id == MultiCapturePlan.ids[position],
        )
        check(value.targets.map { it.id } == MultiCapturePlan.targets(value.id))
        val recipe = MultiCapturePlan.recipe(value.id)
        check(value.algorithm == recipe.algorithm)
        val encoded = value.publicKey.encoded
        check(MessageDigest.isEqual(encoded, checkNotNull(expectedPublicKeys[recipe.role])))
        val directory = output.resolve("portable").resolve(value.id)
        Files.createDirectory(directory)
        Files.writeString(
            directory.resolve("document.xml"),
            value.xml,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        Files.write(directory.resolve("public-key.x509"), encoded, StandardOpenOption.CREATE_NEW)
        Files.writeString(
            directory.resolve("targets.tsv"),
            targets(value),
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        position++
        references += value.targets.size
    }

    fun complete(): Unit =
        check(position == MultiTotals.CAPTURES && references == MultiTotals.PORTABLE_REFERENCES)

    private fun targets(value: MultiCapture): String = buildString {
        append("same-document-multireference-targets-v1\n")
        append("signatureAlgorithm\t${value.algorithm.uri}\n")
        value.targets.forEachIndexed { index, target ->
            val location = target.location
            val parent = checkNotNull(location.expectedParentName)
            val fields =
                listOf(
                    index.toString(),
                    "#${target.id}",
                    location.elementPath.joinToString("."),
                    location.expectedName.namespaceUri,
                    location.expectedName.localName,
                    parent.namespaceUri,
                    parent.localName,
                )
            check(fields.none { it.any { character -> character in "\t\r\n" } })
            append(fields.joinToString("\t"))
            append('\n')
        }
    }
}
