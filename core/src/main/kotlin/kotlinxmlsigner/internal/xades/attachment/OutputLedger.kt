package kotlinxmlsigner.internal.xades.attachment

import java.io.OutputStream
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

internal enum class Budget {
    TOKEN,
    FINAL_XML,
    BYTE_WORK,
    VISITS,
}

internal class OutputFailure(val budget: Budget, cause: Throwable? = null) :
    RuntimeException(budget.name, cause)

/**
 * Counters are private to one attachment. They cover the shell traversal, shell write and final
 * output.
 */
internal class OutputLedger(
    inputLimit: Int,
    outputLimit: Int,
    private val tokenLimit: Int,
    private val byteLimit: Int,
    private val visitLimit: Int,
) {
    private val finalLimit = minOf(a = inputLimit, b = outputLimit)
    var visits: Int = 0
        private set

    var encodings: Int = 0
        private set

    var bytesCharged: Int = 0
        private set

    init {
        require(
            inputLimit in 0..MAX_INPUT_BYTES &&
                outputLimit in 0..MAX_FINAL_BYTES &&
                tokenLimit in 0..MAX_TOKEN_BYTES,
        )
        require(byteLimit in 0..MAX_BYTE_WORK && visitLimit in 0..MAX_VISITS)
    }

    fun visit() {
        if (visits >= visitLimit) throw OutputFailure(Budget.VISITS)
        visits++
    }

    fun encodedLength(tokenBytes: Int): Int {
        if (tokenBytes !in 0..tokenLimit) throw OutputFailure(Budget.TOKEN)
        return ((tokenBytes + BASE64_INPUT_BYTES - 1) / BASE64_INPUT_BYTES) * BASE64_OUTPUT_BYTES
    }

    fun shellLimit(encodedSize: Int): Int {
        if (encodedSize > finalLimit) throw OutputFailure(Budget.FINAL_XML)
        if (encodedSize > byteLimit) throw OutputFailure(Budget.BYTE_WORK)
        // The shell emits S bytes. The final document writes S + encodedSize.
        return minOf(a = finalLimit - encodedSize, b = (byteLimit - encodedSize) / 2)
    }

    fun shellFailure(encodedSize: Int, cause: Throwable): Nothing {
        val byOutput = finalLimit - encodedSize
        val byWork = (byteLimit - encodedSize) / 2
        throw OutputFailure(
            budget = if (byOutput <= byWork) Budget.FINAL_XML else Budget.BYTE_WORK,
            cause = cause,
        )
    }

    fun finish(
        shell: ByteArray,
        offset: Int,
        token: ByteArray,
        encodedSize: Int,
        context: CoroutineContext,
    ): String {
        check(encodedLength(token.size) == encodedSize && shell.size <= shellLimit(encodedSize))
        check(bytesCharged == 0 && encodings == 0 && offset in 0..shell.size)
        context.ensureActive()
        val frame = context[XmlWorkFrame]
        frame?.requireOutput(shell.size + encodedSize)
        val output = ByteArray(shell.size + encodedSize)
        bytesCharged = shell.size + output.size
        frame?.emitted(offset)
        shell.copyInto(output, endIndex = offset)
        val end = offset + encodedSize
        encodings++
        val position =
            BoundedTimestampOutput(output = output, offset = offset, end = end, frame = frame)
                .use { sink ->
                    Base64.getEncoder().wrap(sink).use { encoder ->
                        var cursor = 0
                        while (cursor < token.size) {
                            context.ensureActive()
                            val length = minOf(a = TOKEN_CHUNK_BYTES, b = token.size - cursor)
                            encoder.write(token, cursor, length)
                            cursor += length
                        }
                    }
                    sink.position
                }
        check(position == end)
        frame?.emitted(shell.size - offset)
        shell.copyInto(output, destinationOffset = end, startIndex = offset)
        context.ensureActive()
        return output.decodeToString(throwOnInvalidSequence = true)
    }

    private companion object {
        const val MAX_INPUT_BYTES: Int = 1_048_576
        const val MAX_FINAL_BYTES: Int = 4_194_304
        const val MAX_TOKEN_BYTES: Int = 65_536
        const val MAX_BYTE_WORK: Int = 8_388_608
        const val MAX_VISITS: Int = 1_600_000
        const val BASE64_INPUT_BYTES: Int = 3
        const val BASE64_OUTPUT_BYTES: Int = 4
        const val TOKEN_CHUNK_BYTES: Int = 4096
    }
}

/** Buffer-backed stream restricted to the exact Base64 region of one output array. */
private class BoundedTimestampOutput(
    private val output: ByteArray,
    offset: Int,
    private val end: Int,
    private val frame: XmlWorkFrame?,
) : OutputStream() {
    var position: Int = offset
        private set

    override fun write(value: Int) {
        check(position < end)
        frame?.emitted(1)
        output[position++] = value.toByte()
    }

    override fun write(source: ByteArray, from: Int, length: Int) {
        check(length <= end - position)
        frame?.emitted(length)
        source.copyInto(
            destination = output,
            destinationOffset = position,
            startIndex = from,
            endIndex = from + length,
        )
        position += length
    }
}
