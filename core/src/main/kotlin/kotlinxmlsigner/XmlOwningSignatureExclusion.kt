package kotlinxmlsigner

/** Application coverage policy for the exact selected Signature's actual enveloped removal. */
public enum class XmlOwningSignatureExclusion {
    /** No excluded Signature subtree may be accepted as complete required payload coverage. */
    FORBID,
    /** Allow only the exact owning transform's Signature hole; other signatures remain content. */
    ALLOW_EXACT_TRANSFORM_OWNER,
}
