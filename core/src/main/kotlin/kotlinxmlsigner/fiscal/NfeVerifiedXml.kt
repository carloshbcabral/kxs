package kotlinxmlsigner.fiscal

import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.fiscal.NfeCancellationTarget
import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/** An immutable XML snapshot and the exact subtrees whose integrity was verified. */
public class NfeVerifiedXml
internal constructor(
    /** The exact input string used for verification. */
    public val xml: String,
    targets: List<XmlSameDocumentReferenceTarget>,
) {
    /** Authenticated targets in operation order. Content outside these targets is unverified. */
    public val targets: List<XmlSameDocumentReferenceTarget> =
        signatureInputCopy(
            values = targets,
            maximumEntries = NfeCancellationTarget.MAX_EVENTS,
            inputName = "targets",
            validate = {},
        )
}
