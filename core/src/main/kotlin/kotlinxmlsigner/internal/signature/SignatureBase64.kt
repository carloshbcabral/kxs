package kotlinxmlsigner.internal.signature

import kotlin.io.encoding.Base64

internal enum class Base64Rejection {
    MALFORMED,
    NON_CANONICAL,
    DECODED_LIMIT,
}

/** Enforces bounded XSD base64Binary syntax before decoding. */
internal object SignatureBase64 {
    private const val GROUP_CHARACTERS: Int = 4
    private const val GROUP_BYTES: Long = 3L
    private const val CHECKPOINT_INTERVAL: Int = 1024

    fun decode(
        lexical: String,
        maximumLexicalCharacters: Int,
        maximumDecodedBytes: Int,
        checkpoint: () -> Unit,
    ): ByteArray {
        require(maximumLexicalCharacters >= 0) {
            "maximumLexicalCharacters must be non-negative."
        }
        require(maximumDecodedBytes >= 0) { "maximumDecodedBytes must be non-negative." }
        if (lexical.length > maximumLexicalCharacters) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return decodeBounded(lexical, maximumDecodedBytes, checkpoint) { reason ->
            if (reason == Base64Rejection.DECODED_LIMIT) {
                rejectSignature(SignatureRejection.VALUE_LIMIT)
            }
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
    }

    /** The caller bounds source text and owns the diagnostic vocabulary. */
    fun decodeBounded(
        lexical: String,
        maximumDecodedBytes: Int,
        checkpoint: () -> Unit,
        reject: (Base64Rejection) -> Nothing,
    ): ByteArray {
        checkpoint()
        val decodedLength = measuredLength(lexical, checkpoint, reject)
        if (decodedLength > maximumDecodedBytes.toLong()) {
            reject(Base64Rejection.DECODED_LIMIT)
        }
        checkpoint()
        val compacted = compact(lexical, checkpoint)
        val result =
            try {
                Base64.decode(compacted)
            } catch (_: IllegalArgumentException) {
                reject(Base64Rejection.MALFORMED)
            }
        checkpoint()
        return result
    }

    private fun measuredLength(
        lexical: String,
        checkpoint: () -> Unit,
        reject: (Base64Rejection) -> Nothing,
    ): Long {
        var symbols = 0
        var padding = 0
        var lastData = '\u0000'
        for (index in lexical.indices) {
            if (index % CHECKPOINT_INTERVAL == 0) checkpoint()
            val character = lexical[index]
            when {
                character in " \t\r\n" -> {}
                character == '=' -> {
                    padding++
                    if (padding > 2) reject(Base64Rejection.MALFORMED)
                    symbols++
                }
                !isAlphabet(character) || padding != 0 -> {
                    reject(Base64Rejection.MALFORMED)
                }
                else -> {
                    lastData = character
                    symbols++
                }
            }
        }
        validateTail(symbols = symbols, padding = padding, lastData = lastData, reject = reject)
        return symbols.toLong() / GROUP_CHARACTERS * GROUP_BYTES - padding
    }

    private fun validateTail(
        symbols: Int,
        padding: Int,
        lastData: Char,
        reject: (Base64Rejection) -> Nothing,
    ) {
        val remainder = symbols % GROUP_CHARACTERS
        if (remainder != 0) {
            // An omitted tail pad is decodable, unlike a truncated or partial group.
            if (padding == 0 && remainder > 1) reject(Base64Rejection.NON_CANONICAL)
            reject(Base64Rejection.MALFORMED)
        }
        if (!hasCanonicalPadding(padding, lastData)) reject(Base64Rejection.NON_CANONICAL)
    }

    private fun hasCanonicalPadding(padding: Int, lastData: Char): Boolean {
        // XSD 1.0 section 3.2.16 B04/B16 sets require unused terminal bits to be zero.
        return when (padding) {
            2 -> lastData in "AQgw"
            1 -> lastData in "AEIMQUYcgkosw048"
            else -> true
        }
    }

    private fun compact(lexical: String, checkpoint: () -> Unit): String = buildString {
        for (index in lexical.indices) {
            if (index % CHECKPOINT_INTERVAL == 0) checkpoint()
            val character = lexical[index]
            if (character !in " \t\r\n") append(character)
        }
    }

    private fun isAlphabet(character: Char): Boolean =
        when (character) {
            in 'A'..'Z',
            in 'a'..'z',
            in '0'..'9',
            '+',
            '/' -> true
            else -> false
        }
}
