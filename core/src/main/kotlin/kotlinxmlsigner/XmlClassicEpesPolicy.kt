package kotlinxmlsigner

import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.xades.policy.PlatformPolicyUriParser
import kotlinxmlsigner.internal.xades.policy.PolicyUriRules

private const val MAX_POLICY_DOCUMENT_BYTES = 1_048_576

/**
 * An application-authorized explicit Classic signature policy.
 *
 * [document] is copied at construction. Its exact bytes, including whitespace and line endings,
 * must match the signed SHA-256 digest. The identifier must be a bounded absolute URN or HTTPS URI.
 * The SPURI must be a bounded, literal HTTPS URI. Both are compared with the authenticated XML
 * without normalization or resolution. Both values use at most 1,024 printable ASCII characters.
 * Schemes must be lowercase. Fragments and user information are excluded. HTTPS requires a host.
 * Host names cannot contain underscores. Bracketed IP literals are handled by the URI parser.
 *
 * @throws IllegalArgumentException for unsupported URI syntax or an empty document or one exceeding
 *   1 MiB.
 */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlClassicEpesPolicy(
    /** Exact identifier required in the signed policy. */
    public val identifier: String,
    /** Exact SPURI qualifier required in the signed policy. */
    public val permittedSpuri: String,
    document: ByteArray,
) {
    private val bytes: ByteArray

    init {
        require(PolicyUriRules.isIdentifier(identifier, PlatformPolicyUriParser)) {
            "Unsupported expected policy identifier."
        }
        require(PolicyUriRules.isLocation(permittedSpuri, PlatformPolicyUriParser)) {
            "Unsupported permitted policy location."
        }
        require(document.size in 1..MAX_POLICY_DOCUMENT_BYTES) {
            "The local policy document is empty or exceeds the EPES byte limit."
        }
        bytes = document.copyOf()
    }

    // A policy without transforms is hashed exactly as supplied, including line endings.
    internal fun matchesDigest(claimed: ByteArray, matcher: ReferenceDigestMatcher): Boolean =
        matcher.matchesDigest(canonicalBytes = bytes, expected = claimed)
}
