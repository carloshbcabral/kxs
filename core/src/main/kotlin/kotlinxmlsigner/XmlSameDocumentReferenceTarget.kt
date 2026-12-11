package kotlinxmlsigner

/**
 * One exact bare-ID URI and an independent expected XML source location.
 *
 * Construction does not resolve XML or authenticate a location. The creation operation checks the
 * registered ID and this location against the same owned snapshot before private-key access.
 */
public class XmlSameDocumentReferenceTarget(
    /** Exact #NCName spelling; aliases and external resources are outside this profile. */
    public val referenceUri: String,
    /** Required path, expanded QName and actual parent QName of the complete target subtree. */
    public val location: XmlElementLocation,
)
