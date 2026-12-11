package kotlinxmlsigner.internal.signature

import java.util.Base64

/** Validates bounded XSD base64Binary syntax before using the platform's basic decoder. */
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
        checkpoint()
        val decodedLength = measuredLength(lexical, checkpoint)
        if (decodedLength > maximumDecodedBytes.toLong()) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        checkpoint()
        val compacted = compact(lexical, checkpoint)
        val result =
            try {
                Base64.getDecoder().decode(compacted)
            } catch (_: IllegalArgumentException) {
                rejectSignature(SignatureRejection.MALFORMED_VALUE)
            }
        checkpoint()
        return result
    }

    private fun measuredLength(lexical: String, checkpoint: () -> Unit): Long {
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
                    if (padding > 2) rejectSignature(SignatureRejection.MALFORMED_VALUE)
                    symbols++
                }
                !isAlphabet(character) || padding != 0 -> {
                    rejectSignature(SignatureRejection.MALFORMED_VALUE)
                }
                else -> {
                    lastData = character
                    symbols++
                }
            }
        }
        if (symbols % GROUP_CHARACTERS != 0) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
        validatePadding(padding, lastData)
        return symbols.toLong() / GROUP_CHARACTERS * GROUP_BYTES - padding
    }

    private fun validatePadding(padding: Int, lastData: Char): Unit {
        // XSD 1.0 section 3.2.16 B04/B16 sets require unused terminal bits to be zero.
        val isValid =
            when (padding) {
                2 -> lastData in "AQgw"
                1 -> lastData in "AEIMQUYcgkosw048"
                else -> true
            }
        if (!isValid) rejectSignature(SignatureRejection.MALFORMED_VALUE)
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
