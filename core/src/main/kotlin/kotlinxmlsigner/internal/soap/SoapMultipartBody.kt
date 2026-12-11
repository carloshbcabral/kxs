package kotlinxmlsigner.internal.soap

private const val CR: Byte = 13
private const val LF: Byte = 10
private const val DASH: Byte = 45
private const val SPACE: Byte = 32
private const val TAB: Byte = 9

internal data class MimeBoundary(val start: Int, val next: Int, val isClosed: Boolean)

internal class MultipartBody(private val data: ByteArray, private val prefix: ByteArray) {
    fun nextBoundary(start: Int): MimeBoundary {
        var line = start
        while (line < data.size) {
            val end = lineEnd(line)
            val candidate = delimiter(line, end)
            if (candidate != null) return candidate
            if (end == data.size) break
            line = end + 2
        }
        multipartFailure(SoapMultipartFailure.MALFORMED_FRAMING)
    }

    fun headers(start: Int, limit: Int): MultipartHeaders {
        val fields = MultipartHeaderFields()
        var line = start
        while (line < data.size) {
            val end = lineEnd(line)
            if (end == data.size) multipartFailure(SoapMultipartFailure.MALFORMED_FRAMING)
            if (end - start + 2 > limit) multipartFailure(SoapMultipartFailure.HEADER_LIMIT)
            if (end == line) return fields.finish(end + 2)
            fields.add(data.decodeToString(startIndex = line, endIndex = end))
            line = end + 2
        }
        multipartFailure(SoapMultipartFailure.MALFORMED_FRAMING)
    }

    fun partBytes(start: Int, boundary: Int): ByteArray =
        data.copyOfRange(
            fromIndex = start,
            toIndex = if (boundary == start) start else boundary - 2,
        )

    private fun lineEnd(start: Int): Int {
        var index = start
        while (index < data.lastIndex) {
            if (data[index] == CR && data[index + 1] == LF) return index
            index++
        }
        return data.size
    }

    private fun delimiter(line: Int, end: Int): MimeBoundary? {
        if (end - line < prefix.size || prefix.indices.any { data[line + it] != prefix[it] }) {
            return null
        }
        var after = line + prefix.size
        val isClosed = end - after >= 2 && data[after] == DASH && data[after + 1] == DASH
        if (isClosed) after += 2
        while (after < end && (data[after] == SPACE || data[after] == TAB)) after++
        if (after != end || (!isClosed && end == data.size)) {
            multipartFailure(SoapMultipartFailure.MALFORMED_FRAMING)
        }
        return MimeBoundary(
            start = line,
            next = if (end == data.size) end else end + 2,
            isClosed = isClosed,
        )
    }
}
