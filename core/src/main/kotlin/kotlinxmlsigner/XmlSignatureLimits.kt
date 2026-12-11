package kotlinxmlsigner

/**
 * Eight independent, nonnegative signature-operation budgets; zero rejects work needing capacity.
 */
public class XmlSignatureLimits(
    /** Maximum ordered direct SignedInfo References. */
    public val maxReferences: Int = 16,
    /** Maximum admitted transforms in each Reference. */
    public val maxTransformsPerReference: Int = 2,
    /** Maximum completed canonical SignedInfo bytes. */
    public val maxSignedInfoBytes: Int = 262_144,
    /** Maximum digest input bytes for each Reference, canonical XML or admitted raw octets. */
    public val maxReferenceBytes: Int = 4_194_304,
    /** Maximum aggregate canonical bytes, including SignedInfo and every Reference. */
    public val maxCanonicalBytes: Int = 8_388_608,
    /** Maximum SignatureValue lexical UTF-16 units, including XML whitespace. */
    public val maxSignatureLexicalCharacters: Int = 8_192,
    /** Maximum decoded SignatureValue bytes before algorithm-specific width validation. */
    public val maxSignatureBytes: Int = 1_024,
    /** Maximum DigestValue lexical UTF-16 units, including XML whitespace. */
    public val maxDigestLexicalCharacters: Int = 256,
) {
    init {
        require(maxReferences >= 0) { "maxReferences must be non-negative." }
        require(maxTransformsPerReference >= 0) {
            "maxTransformsPerReference must be non-negative."
        }
        require(maxSignedInfoBytes >= 0) { "maxSignedInfoBytes must be non-negative." }
        require(maxReferenceBytes >= 0) { "maxReferenceBytes must be non-negative." }
        require(maxCanonicalBytes >= 0) { "maxCanonicalBytes must be non-negative." }
        require(maxSignatureLexicalCharacters >= 0) {
            "maxSignatureLexicalCharacters must be non-negative."
        }
        require(maxSignatureBytes >= 0) { "maxSignatureBytes must be non-negative." }
        require(maxDigestLexicalCharacters >= 0) {
            "maxDigestLexicalCharacters must be non-negative."
        }
    }
}
