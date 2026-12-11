package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/**
 * Exact required payload and one authenticated direct-Reference witness; all References still
 * count.
 *
 * @property location exact required payload location in the owned source.
 * @property referenceIndex explicitly selected direct-Reference witness.
 * @property comments required comment treatment for admission and application exposure.
 * @property owningSignatureExclusion whether the actual enveloped owner may be excluded.
 * @param requiredNamespaceBindings privately copied application requirements; QName semantics are
 *   not inferred from strings, and binding names/URIs are checked by bounded worker-side
 *   validation.
 * @param maximumNamespaceBindings independent construction copy budget, rechecked against the
 *   verification operation's receipt limits before admission work.
 */
public class XmlPayloadRequirement(
    /** Required payload path, expanded QName and actual parent QName in the owned source. */
    public val location: XmlElementLocation,
    /** Zero-based direct SignedInfo Reference index chosen as the complete payload witness. */
    public val referenceIndex: Int = 0,
    /** Whether required payload comments must be committed and exposed. */
    public val comments: XmlPayloadComments = XmlPayloadComments.EXCLUDE,
    /** Whether the exact actual owning-Signature transform exclusion is allowed in coverage. */
    public val owningSignatureExclusion: XmlOwningSignatureExclusion =
        XmlOwningSignatureExclusion.ALLOW_EXACT_TRANSFORM_OWNER,
    requiredNamespaceBindings: List<XmlRequiredNamespaceBinding> = emptyList(),
    maximumNamespaceBindings: Int = 128,
) {
    /**
     * Unmodifiable owned namespace requirement list; entries are recursively immutable descriptors.
     */
    public val requiredNamespaceBindings: List<XmlRequiredNamespaceBinding>

    init {
        require(referenceIndex >= 0) { "referenceIndex must be non-negative." }
        this.requiredNamespaceBindings =
            signatureInputCopy(
                values = requiredNamespaceBindings,
                maximumEntries = maximumNamespaceBindings,
                inputName = "requiredNamespaceBindings",
                validate = {},
            )
    }
}
