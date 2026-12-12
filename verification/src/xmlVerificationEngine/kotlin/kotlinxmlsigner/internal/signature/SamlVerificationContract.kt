package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.saml.SamlAssertionTrust
import kotlinxmlsigner.internal.saml.SamlElementSignature
import kotlinxmlsigner.internal.saml.SamlSignatureElement
import kotlinxmlsigner.internal.saml.SamlVerifiedElement
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val KEY_LIMIT = 8
private const val SHA256_BYTES = 32
private val expectedSignature = byteArrayOf(1, 2, 3)
private const val DIGEST = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
private const val SIGNATURE =
    """<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#owner"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>$DIGEST</DigestValue></Reference></SignedInfo><SignatureValue>AQID</SignatureValue></Signature>"""

private fun SamlSignatureElement.document(signature: String): String {
    val body =
        when (this) {
            SamlSignatureElement.ASSERTION -> """Version="2.0"><Issuer>issuer</Issuer>$signature"""
            SamlSignatureElement.RESPONSE ->
                """Version="2.0" IssueInstant="2026-01-01T00:00:00Z">$signature<Status><StatusCode Value="ok"/></Status>"""
            SamlSignatureElement.METADATA_ENTITY -> """entityID="urn:entity">$signature"""
            SamlSignatureElement.METADATA_GROUP ->
                """>$signature<EntityDescriptor entityID="urn:entity"/>"""
        }
    return """<$localName xmlns="$namespace" ID="owner" $body</$localName>"""
}

private enum class Handle {
    FIRST,
    SECOND,
}

/** Synthetic outcomes exercise orchestration only. No cryptographic primitive is implemented. */
private class SamlProbe(val kind: SamlSignatureElement, val isDigestValid: Boolean = true) :
    VerificationOperations<Handle> {
    val attempted = mutableListOf<Handle>()
    var digests = 0

    override fun verify(
        key: Handle,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(
            method == SignatureMethod.RSA_SHA256 && signatureValue.contentEquals(expectedSignature),
        )
        check("URI=\"#owner\"" in signedInfo.decodeToString())
        attempted.add(key)
        return key == Handle.SECOND
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        val payload = canonicalBytes.decodeToString()
        check(payload.startsWith("<" + kind.localName + " ") && "<Signature" !in payload)
        check(expected.contentEquals(ByteArray(SHA256_BYTES) { it.toByte() }))
        digests++
        return isDigestValid
    }

    fun run(trust: SamlAssertionTrust<Handle>, signature: String = SIGNATURE): SamlVerifiedElement {
        val work = XmlSelectionWork(XmlReferenceLimits()) {}
        val policy = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "ID")))
        val snapshot = XmlSnapshot.prepare(kind.document(signature), idPolicy = policy, work = work)
        val tree = SignatureTree(snapshot, work)
        val engine =
            SignatureVerificationEngine(
                tree = tree,
                limits = SignatureOperationLimits(),
                xmlOutputLimit = Int.MAX_VALUE,
                crypto = this,
            )
        return SamlElementSignature(tree, engine).verify(snapshot.rootKey, kind, trust)
    }
}

internal fun checkSamlVerification() {
    val keys = mutableListOf(Handle.FIRST, Handle.SECOND)
    val validated = mutableListOf<Handle>()
    val trust = SamlAssertionTrust(keys) { validated.add(it) }
    check(validated == listOf(Handle.FIRST, Handle.SECOND, Handle.FIRST, Handle.SECOND))
    keys.clear()
    check(SamlAssertionTrust(List(KEY_LIMIT) { Handle.FIRST }) {}.keys.size == KEY_LIMIT)
    for (count in listOf(0, KEY_LIMIT + 1)) {
        try {
            SamlAssertionTrust(List(count) { Handle.FIRST }) {}
            error("Unexpected trust size")
        } catch (_: IllegalArgumentException) {
            // Both construction bounds are mandatory.
        }
    }
    for (kind in SamlSignatureElement.entries) {
        val success = SamlProbe(kind)
        val checked = success.run(trust)
        check(checked.trustedKeyIndex == 1 && checked.authenticatedElement != null)
        check(success.attempted == listOf(Handle.FIRST, Handle.SECOND) && success.digests == 1)

        val mismatch = SamlProbe(kind, isDigestValid = false)
        val failed = mismatch.run(trust)
        check(failed.trustedKeyIndex == null && failed.authenticatedElement == null)
        check(mismatch.digests == 1)

        val wrongOwner = SamlProbe(kind)
        try {
            wrongOwner.run(trust, SIGNATURE.replace(oldValue = "#owner", newValue = "#other"))
            error("Expected a reference selection failure")
        } catch (failure: SignatureOperationException) {
            check(failure.reason == SignatureRejection.SIGNATURE_SELECTION)
        }
        check(wrongOwner.attempted.isEmpty() && wrongOwner.digests == 0)
    }
}
