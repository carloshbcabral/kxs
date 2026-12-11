package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureRejection

internal suspend fun GapSuite.base64Cases() {
    fun decode(value: String, lexical: Int = 4096, bytes: Int = 4096): ByteArray =
        SignatureBase64.decode(
            lexical = value,
            maximumLexicalCharacters = lexical,
            maximumDecodedBytes = bytes,
            checkpoint = checkpoint,
        )
    case("SG001") { check(decode("").isEmpty()) }
    case("SG002") { check(decode(" \tA\rA\n==").contentEquals(byteArrayOf(0))) }
    case("SG003") { check(decode("/w==").contentEquals(byteArrayOf(-1))) }
    case("SG004") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AA===") } }
    case("SG005") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AA=A") } }
    case("SG006") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AAA") } }
    case("SG007") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AB==") } }
    case("SG008") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AAB=") } }
    case("SG009") { expectShape(SignatureRejection.MALFORMED_VALUE) { decode("AA@=") } }
    case("SG010") {
        expectShape(SignatureRejection.VALUE_LIMIT) {
            decode(value = "AAAA", lexical = 3, bytes = 3)
        }
    }
    case("SG011") {
        expectShape(SignatureRejection.VALUE_LIMIT) {
            decode(value = "AAAA", lexical = 4, bytes = 2)
        }
    }
}
