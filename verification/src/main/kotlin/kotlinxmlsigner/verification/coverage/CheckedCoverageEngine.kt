package kotlinxmlsigner.verification.coverage

import java.io.ByteArrayOutputStream
import java.io.PrintStream

/** The native loader can emit WARN and return empty data instead of throwing. */
internal fun <T> checkedCoverageEngine(operation: () -> T): T {
    val originalOut = System.out
    val originalErr = System.err
    val captured = ByteArrayOutputStream()
    PrintStream(captured, true, Charsets.UTF_8).use { stream ->
        val result =
            try {
                System.setOut(stream)
                System.setErr(stream)
                operation()
            } finally {
                System.setOut(originalOut)
                System.setErr(originalErr)
            }
        val text = captured.toString(Charsets.UTF_8)
        originalOut.print(text)
        check(!coverageWarning.containsMatchIn(text)) { "Native coverage data/report warning." }
        return result
    }
}
