package kotlinxmlsigner.internal.xades

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.XmlClassicEpesPolicyStatus
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MAX_POLICY_URI_CHARACTERS = 1024
private const val POLICY_ID = "SignaturePolicyId"
private const val POLICY_IMPLIED = "SignaturePolicyImplied"

internal data class ClassicEpesPolicyAssessment(
    val status: XmlClassicEpesPolicyStatus,
    val reason: String? = null,
) {
    companion object {
        val NotAssessed = ClassicEpesPolicyAssessment(XmlClassicEpesPolicyStatus.NOT_ASSESSED)
    }
}

/** Reads policy only within the authenticated SignedSignatureProperties selected by Classic. */
internal class ClassicEpesPolicyInspection(
    private val tree: ProfileSemanticTree,
    private val crypto: SignatureCrypto,
) {
    fun inspect(signed: XmlNodeKey, expected: XmlClassicEpesPolicy): ClassicEpesPolicyAssessment =
        try {
            checkPolicy(signed, expected)
            ClassicEpesPolicyAssessment(XmlClassicEpesPolicyStatus.MATCH)
        } catch (failure: ProfileSemanticFailure) {
            val status =
                if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                    XmlClassicEpesPolicyStatus.UNSUPPORTED
                } else {
                    XmlClassicEpesPolicyStatus.REJECTED
                }
            ClassicEpesPolicyAssessment(status, failure.code)
        } catch (failure: SignatureOperationException) {
            ClassicEpesPolicyAssessment(
                XmlClassicEpesPolicyStatus.NOT_ASSESSED,
                "POLICY_SIGNATURE_" + failure.reason.name,
            )
        } catch (failure: XmlReferenceException) {
            ClassicEpesPolicyAssessment(
                XmlClassicEpesPolicyStatus.NOT_ASSESSED,
                "POLICY_REFERENCE_" + failure.reason.name,
            )
        }

    private fun checkPolicy(signed: XmlNodeKey, expected: XmlClassicEpesPolicy) {
        val container =
            tree.children(signed).singleOrNull { tree.named(it, "SignaturePolicyIdentifier") }
                ?: semanticReject("POLICY_PROPERTY_MISSING")
        val explicit = explicitChoice(container)
        tree.attributes(explicit, emptySet())
        if (
            tree.children(explicit).any { child ->
                tree.named(
                    key = child,
                    local = "Transforms",
                    namespace = SignatureAlgorithms.NAMESPACE,
                )
            }
        ) {
            semanticUnsupported("POLICY_TRANSFORMS")
        }
        tree.sequence(explicit, listOf("SigPolicyId", "SigPolicyHash", "SigPolicyQualifiers"))
        val identifier = identifier(tree.one(explicit, "SigPolicyId"))
        val digest = digest(tree.one(explicit, "SigPolicyHash"))
        val qualifiers =
            tree.children(explicit).singleOrNull { tree.named(it, "SigPolicyQualifiers") }
                ?: semanticUnsupported("POLICY_QUALIFIER_MISSING")
        val location = spuri(qualifiers)
        if (identifier != expected.identifier) semanticReject("POLICY_IDENTIFIER_MISMATCH")
        if (location != expected.permittedSpuri) semanticReject("POLICY_SPURI_MISMATCH")
        if (!expected.matchesDigest(digest, crypto)) semanticReject("POLICY_DIGEST_MISMATCH")
    }

    private fun explicitChoice(container: XmlNodeKey): XmlNodeKey {
        tree.attributes(container, emptySet())
        val choice =
            tree.sequence(container, listOf(POLICY_ID, POLICY_IMPLIED)).singleOrNull()
                ?: semanticReject("POLICY_CHOICE")
        if (tree.named(choice, POLICY_IMPLIED)) {
            tree.attributes(choice, emptySet())
            tree.empty(choice)
            semanticUnsupported("POLICY_IMPLIED")
        }
        return choice
    }

    private fun identifier(id: XmlNodeKey): String {
        tree.attributes(id, emptySet())
        tree.sequence(id, listOf("Identifier"))
        val value = tree.one(id, "Identifier")
        if (tree.attributes(value, setOf("Qualifier")).isNotEmpty()) {
            semanticUnsupported("POLICY_IDENTIFIER_QUALIFIER")
        }
        return tree.text(value, MAX_POLICY_URI_CHARACTERS).also {
            if (!isPolicyIdentifier(it)) semanticUnsupported("POLICY_IDENTIFIER_SYNTAX")
        }
    }

    private fun digest(hash: XmlNodeKey): ByteArray {
        tree.attributes(hash, emptySet())
        val fields = tree.children(hash)
        if (
            fields.size != 2 ||
                !tree.named(
                    key = fields[0],
                    local = "DigestMethod",
                    namespace = SignatureAlgorithms.NAMESPACE,
                ) ||
                !tree.named(
                    key = fields[1],
                    local = "DigestValue",
                    namespace = SignatureAlgorithms.NAMESPACE,
                )
        ) {
            semanticReject("POLICY_DIGEST_STRUCTURE")
        }
        val algorithm =
            tree.attributes(fields[0], setOf("Algorithm"))["Algorithm"]
                ?: semanticReject("POLICY_DIGEST_ALGORITHM_MISSING")
        tree.empty(fields[0])
        if (algorithm != SignatureAlgorithms.SHA256) semanticUnsupported("POLICY_DIGEST_ALGORITHM")
        tree.attributes(fields[1], emptySet())
        return tree.binary(fields[1], SignatureAlgorithms.SHA256_BYTES).also {
            if (it.size != SignatureAlgorithms.SHA256_BYTES) semanticReject("POLICY_DIGEST_SIZE")
        }
    }

    private fun spuri(qualifiers: XmlNodeKey): String {
        tree.attributes(qualifiers, emptySet())
        val qualifier =
            tree.children(qualifiers).singleOrNull()
                ?: semanticUnsupported("POLICY_QUALIFIER_CARDINALITY")
        if (!tree.named(qualifier, "SigPolicyQualifier")) semanticReject("POLICY_QUALIFIER_ELEMENT")
        tree.attributes(qualifier, emptySet())
        val value =
            tree.children(qualifier).singleOrNull()
                ?: semanticUnsupported("POLICY_QUALIFIER_CARDINALITY")
        if (!tree.named(value, "SPURI")) semanticUnsupported("POLICY_QUALIFIER_SYNTAX")
        tree.attributes(value, emptySet())
        return tree.text(value, MAX_POLICY_URI_CHARACTERS).also {
            if (!isPolicyLocation(it)) semanticUnsupported("POLICY_SPURI_SYNTAX")
        }
    }
}

private fun policyUri(value: String): URI? {
    if (value.length !in 1..MAX_POLICY_URI_CHARACTERS || value.any { it !in '!'..'~' }) return null
    return try {
        URI(value).takeIf { it.isAbsolute && it.rawFragment == null }
    } catch (_: URISyntaxException) {
        null
    }
}

internal fun isPolicyIdentifier(value: String): Boolean {
    val uri = policyUri(value) ?: return false
    return (uri.scheme == "urn" && uri.isOpaque) || isHttpsPolicyUri(uri)
}

internal fun isPolicyLocation(value: String): Boolean =
    policyUri(value)?.let(::isHttpsPolicyUri) == true

private fun isHttpsPolicyUri(uri: URI): Boolean =
    uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null
