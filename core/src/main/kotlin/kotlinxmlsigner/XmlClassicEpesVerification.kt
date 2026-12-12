package kotlinxmlsigner

/**
 * Signed prerequisites and explicit-policy results for the same selected signature.
 *
 * A policy match covers its literal metadata and document digest. Signer trust, certificate status,
 * trusted time and the rules expressed inside the policy document require separate assessment. A
 * failure in the enclosing signed-property grammar is recorded in the signed prerequisites and
 * leaves the policy assessment at [XmlClassicEpesPolicyStatus.NOT_ASSESSED].
 */
// The verifier issues a closed result without public copy or component methods.
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlClassicEpesVerification
internal constructor(
    /** Signature, signed properties, certificate binding and required payload coverage. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
    /** Independent outcome for the expected explicit policy. */
    public val policyStatus: XmlClassicEpesPolicyStatus,
    /** Optional diagnostic code for the policy outcome. */
    public val policyReasonCode: String?,
    /** Owned application content, issued only after all checks required by this operation match. */
    public val payload: XmlProtectedPayload?,
)
