package kotlinxmlsigner.qualification.as4.transport

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.qualification.as4.bridge.As4AndroidProbe

internal object As4MultipartHostCoverage {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        require(args.size == 1)
        val fixtures = Path.of(args.single())
        val signer = Files.readAllBytes(fixtures.resolve("signer.der"))
        val manifest =
            Files.readAllBytes(fixtures.resolve("cases.tsv"))
                .decodeToString(throwOnInvalidSequence = true)
        check(manifest.endsWith('\n'))
        val rows = manifest.dropLast(1).split('\n')
        val expectedCaseCount = 13
        val fieldCount = 4
        val idNumberWidth = 3
        check(rows.size == expectedCaseCount)
        for ((index, row) in rows.withIndex()) {
            val fields = row.split('\t')
            val id = "AS4" + (index + 1).toString().padStart(idNumberWidth, '0')
            check(fields.size == fieldCount && fields.first() == id)
            val observed =
                As4AndroidProbe.observe(
                    certificateDer = signer,
                    received = Files.readAllBytes(fixtures.resolve("$id.dat")),
                    contentType = fields[1].takeIf(String::isNotEmpty),
                    mediaPolicy = fields[2],
                )
            check(observed == fields.last()) {
                "$id differs from the qualified association observation."
            }
            System.out.println("PASS $id")
        }
    }
}
