package kotlinxmlsigner

import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Selects relationship IDs or types from one relationship part. Use the exact part name from
 * [OpcPackage.partNames]. The signature covers the selected, transformed relationships.
 */
public class OpcRelationshipSelection(
    /** Exact name of the relationship part, with the leading slash. */
    public val partName: String,
    relationshipIds: List<String> = emptyList(),
    relationshipTypes: List<String> = emptyList(),
) {
    internal val ids: List<String> = relationshipIds.toList()
    internal val types: List<String> = relationshipTypes.toList()
}

/**
 * Supplies the signing selection and preservation policy. All input collections are copied. Part
 * names must use the exact spelling reported by the opened package.
 *
 * @param partNames whole parts whose expanded bytes are to be authenticated.
 * @param claimedTime signer-claimed instant recorded at whole-second precision in UTC. It provides
 *   no proof of signing time.
 * @param relationships relationship selections to include in the signed manifest.
 * @param existingSignatureKeys caller-supplied keys, keyed by every existing signature part name.
 * @param certificate optional matching end-entity certificate to embed as a discovery hint.
 */
public class OpcPackageSigningOptions(
    partNames: List<String>,
    claimedTime: Instant,
    relationships: List<OpcRelationshipSelection> = emptyList(),
    existingSignatureKeys: Map<String, PublicKey> = emptyMap(),
    certificate: X509Certificate? = null,
) {
    // The epoch second also floors fractional instants before 1970.
    internal val claimedEpochSeconds: Long = claimedTime.epochSecond
    internal val certificate: X509Certificate? = certificate
    internal val parts: List<String> = partNames.toList()
    internal val relationshipSelections: List<OpcRelationshipSelection> = relationships.toList()
    internal val existingKeys: Map<String, PublicKey> = existingSignatureKeys.toMap()
}
