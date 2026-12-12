package kotlinxmlsigner.internal.xml

internal enum class XmlSnapshotNodeKind {
    DOCUMENT,
    ELEMENT,
    TEXT,
    COMMENT,
    INSTRUCTION,
}

internal sealed interface XmlAtomKey

private const val SNAPSHOT_KEY_HASH_MULTIPLIER: Int = 31

/** A final identity token with no caller-controlled equality or hashing. */
internal class XmlSnapshotOwner

/** Opaque ownership is never exported; equal ordinals from different parses are distinct. */
internal class XmlNodeKey
private constructor(
    private val owner: XmlSnapshotOwner,
    val ordinal: Int,
    val kind: XmlSnapshotNodeKind,
) : XmlAtomKey {
    fun belongsTo(candidate: XmlSnapshotOwner): Boolean = owner === candidate

    override fun equals(other: Any?): Boolean =
        other is XmlNodeKey &&
            owner === other.owner &&
            ordinal == other.ordinal &&
            kind == other.kind

    override fun hashCode(): Int =
        (owner.hashCode() * SNAPSHOT_KEY_HASH_MULTIPLIER + ordinal) * SNAPSHOT_KEY_HASH_MULTIPLIER +
            kind.hashCode()

    companion object {
        fun create(owner: XmlSnapshotOwner, ordinal: Int, kind: XmlSnapshotNodeKind): XmlNodeKey =
            XmlNodeKey(owner, ordinal, kind)
    }
}

internal data class XmlAttributeKey(
    val element: XmlNodeKey,
    val namespaceUri: String,
    val localName: String,
) : XmlAtomKey

internal data class XmlNamespaceKey(val element: XmlNodeKey, val prefix: String) : XmlAtomKey

/** Source position and subtree interval; axes have their owning element's source position. */
internal data class XmlSnapshotNode(
    val key: XmlNodeKey,
    val node: XmlNode?,
    val parent: XmlNodeKey?,
    val subtreeEndExclusive: Int,
    val childElementOrdinal: Int,
)

internal data class XmlSnapshotNamespace(val key: XmlNamespaceKey, val uri: String)
