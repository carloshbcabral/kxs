package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.c14n.CanonicalByteOutput
import kotlinxmlsigner.internal.c14n.CanonicalCharacters
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence

/** Direct encoder contracts for real scalar and chunk edges, separate from XML matrices. */
internal object CoreScalarBoundaryProbe {
    private const val CHUNK_EDGE: Int = 1_023
    private const val OUTPUT_BUDGET: Int = 4_096

    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.isEmpty()) { "This scalar boundary probe accepts no arguments." }
        val operations =
            listOf<() -> Unit>(
                { expectInvalid { CanonicalCharacters.text("\uDBFF\uE000", OUTPUT_BUDGET) } },
                { expectInvalid { CanonicalCharacters.attribute("\uD800\uE000", OUTPUT_BUDGET) } },
                {
                    expectInvalid {
                        CanonicalByteOutput(OUTPUT_BUDGET) {}.raw("\uD800\uE000")
                    }
                },
                { verifyChunkEdge { output, text -> output.raw(text) } },
                { verifyChunkEdge { output, text -> output.text(text) } },
                { verifyChunkEdge { output, text -> output.attribute(text) } },
            )
        val rows = operations.mapIndexed { index, operation ->
            val status =
                try {
                    operation()
                    "PASS"
                } catch (_: IllegalStateException) {
                    "FAIL"
                }
            val id = "S" + (index + 1).toString().padStart(length = 3, padChar = '0')
            """{"id":"$id","status":"$status"}"""
        }
        val isAllPassed = rows.all { row -> row.contains(""""status":"PASS"""") }
        System.out.println(
            """{"completed":true,"allPassed":$isAllPassed,"matrix":"core-scalar-boundaries-v1","total":${rows.size},"cases":[${rows.joinToString(",")}]}""",
        )
        check(isAllPassed) { "Scalar boundary contract failed." }
    }

    private fun verifyChunkEdge(append: (CanonicalByteOutput, String) -> Unit) {
        val source = "a".repeat(CHUNK_EDGE) + "\uE000b"
        val output = CanonicalByteOutput(OUTPUT_BUDGET) {}
        append(output, source)
        check(output.result().contentEquals(source.encodeToByteArray()))
    }

    private fun expectInvalid(operation: () -> Unit) {
        try {
            operation()
        } catch (_: InvalidUnicodeSequence) {
            return
        }
        error("Expected rejection of a high surrogate followed by U+E000.")
    }
}
