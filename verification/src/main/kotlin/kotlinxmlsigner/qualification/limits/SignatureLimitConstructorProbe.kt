package kotlinxmlsigner.qualification.limits

import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

private const val NEGATIVE = -1
private const val EQUAL_RSA_BITS = 2048

internal fun main() {
    val limits =
        SignatureOperationLimits(
            maxReferences = 0,
            maxTransformsPerReference = 0,
            maxSignedInfoBytes = 0,
            maxReferenceBytes = 0,
            maxCanonicalBytes = 0,
            maxSignatureLexicalCharacters = 0,
            maxSignatureBytes = 0,
            maxDigestLexicalCharacters = 0,
        )
    check(limits.maxReferences == 0 && limits.maxDigestLexicalCharacters == 0)
    System.out.println("PASS limits-zero")

    reject("maxReferences") { SignatureOperationLimits(maxReferences = NEGATIVE) }
    reject("maxTransformsPerReference") {
        SignatureOperationLimits(maxTransformsPerReference = NEGATIVE)
    }
    reject("maxSignedInfoBytes") { SignatureOperationLimits(maxSignedInfoBytes = NEGATIVE) }
    reject("maxReferenceBytes") { SignatureOperationLimits(maxReferenceBytes = NEGATIVE) }
    reject("maxCanonicalBytes") { SignatureOperationLimits(maxCanonicalBytes = NEGATIVE) }
    reject("maxSignatureLexicalCharacters") {
        SignatureOperationLimits(maxSignatureLexicalCharacters = NEGATIVE)
    }
    reject("maxSignatureBytes") { SignatureOperationLimits(maxSignatureBytes = NEGATIVE) }
    reject("maxDigestLexicalCharacters") {
        SignatureOperationLimits(maxDigestLexicalCharacters = NEGATIVE)
    }

    val rsa = SignatureRsaPolicy(minimumBits = EQUAL_RSA_BITS, maximumBits = EQUAL_RSA_BITS)
    check(rsa.minimumBits == rsa.maximumBits)
    System.out.println("PASS rsa-equal-bounds")
    reject("minimumBits") { SignatureRsaPolicy(minimumBits = NEGATIVE) }
    reject("maximumBits") { SignatureRsaPolicy(minimumBits = EQUAL_RSA_BITS, maximumBits = 0) }
}

private inline fun reject(property: String, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull()
    check(failure is IllegalArgumentException && failure.message?.startsWith("$property ") == true)
    System.out.println("PASS $property")
}
