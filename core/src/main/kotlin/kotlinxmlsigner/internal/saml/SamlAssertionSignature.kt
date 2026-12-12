package kotlinxmlsigner.internal.saml

import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signatureinput.signatureInputCopy
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Verification of one caller-selected SAML 2.0 Assertion on the existing verification snapshot. */
internal class SamlAssertionSignature<K : Any>(
    tree: SignatureTree,
    engine: SignatureVerificationEngine<K>,
) {
    private val verifier = SamlElementSignature(tree, engine)

    fun verify(assertion: XmlNodeKey, trust: SamlAssertionTrust<K>): SamlAssertionVerification {
        val checked = verifier.verify(assertion, SamlSignatureElement.ASSERTION, trust)
        return SamlAssertionVerification(
            authenticatedAssertion = checked.authenticatedElement,
            trustedKeyIndex = checked.trustedKeyIndex,
            result = checked.result,
        )
    }
}

internal data class SamlAssertionVerification(
    val authenticatedAssertion: XmlNodeKey?,
    val trustedKeyIndex: Int?,
    val result: SignatureEngineResult,
)

/** Ordered, caller-authorized public keys within the private profile's verification budget. */
internal class SamlAssertionTrust<K : Any>(keys: List<K>, validate: (K) -> Unit) {
    val keys: List<K> =
        signatureInputCopy(
            values = keys,
            maximumEntries = MAX_TRUSTED_KEYS,
            inputName = "trusted keys",
            validate = validate,
        )

    init {
        require(this.keys.isNotEmpty()) { "At least one trusted key is required." }
    }

    companion object {
        const val MAX_TRUSTED_KEYS: Int = 8
    }
}
