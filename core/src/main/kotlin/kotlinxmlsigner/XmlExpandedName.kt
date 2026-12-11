package kotlinxmlsigner

private const val EXPANDED_NAME_HASH_MULTIPLIER: Int = 31

/**
 * Exact expanded-name identity; no prefix, URI resolution or namespace normalization is applied.
 */
public class XmlExpandedName(
    /** Namespace URI compared exactly; an empty string denotes no namespace. */
    public val namespaceUri: String,
    /** Nonempty local name; full XML name validation remains bounded verification work. */
    public val localName: String,
) {
    init {
        require(localName.isNotEmpty()) { "localName must not be empty." }
    }

    /** Compares the exact namespace URI and local name of another final expanded-name value. */
    public override fun equals(other: Any?): Boolean =
        this === other ||
            (other is XmlExpandedName &&
                namespaceUri == other.namespaceUri &&
                localName == other.localName)

    /** Hashes the same two exact identity components used by equality. */
    public override fun hashCode(): Int =
        EXPANDED_NAME_HASH_MULTIPLIER * namespaceUri.hashCode() + localName.hashCode()

    /** Returns a fixed label without namespace or local-name data. */
    public override fun toString(): String = "XmlExpandedName"
}
