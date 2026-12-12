package kotlinxmlsigner.internal.xades

// The name rules admit ASCII and a subset of Latin-1 letters after NFC. Every other
// composition remains outside that repertoire. Preserve it for the existing rejection.
private val compositions =
    mapOf(
        '\u0300' to ("AEIOUaeiou" to "ÀÈÌÒÙàèìòù"),
        '\u0301' to ("AEIOUYaeiouy" to "ÁÉÍÓÚÝáéíóúý"),
        '\u0302' to ("AEIOUaeiou" to "ÂÊÎÔÛâêîôû"),
        '\u0303' to ("ANOano" to "ÃÑÕãñõ"),
        '\u0308' to ("AEIOUaeiouy" to "ÄËÏÖÜäëïöüÿ"),
        '\u030a' to ("Aa" to "Åå"),
        '\u0327' to ("Cc" to "Çç"),
    )

internal fun composeIssuerText(value: String): String =
    buildString(value.length) {
        for (character in value) {
            val mark =
                when (character) {
                    '\u0340' -> '\u0300'
                    '\u0341' -> '\u0301'
                    else -> character
                }
            val pair = compositions[mark]
            if (pair != null && isNotEmpty()) {
                val index = pair.first.indexOf(last())
                if (index >= 0) {
                    set(lastIndex, pair.second[index])
                    continue
                }
            }
            append(character)
        }
    }
