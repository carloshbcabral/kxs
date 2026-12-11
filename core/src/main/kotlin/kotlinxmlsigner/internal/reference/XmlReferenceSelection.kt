package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot

/** Same-document resolution never fetches, reparses or rewrites the source URI attribute. */
internal object XmlReferenceSelection {
    fun rootElement(snapshot: XmlSnapshot, work: XmlSelectionWork): XmlNodeSelection =
        XmlNodeSelection.Builder(
                snapshot = snapshot,
                work = work,
                areCommentsEligible = true,
                referenceForm = XmlReferenceForm.ROOT_ELEMENT,
            )
            .includeSubtree(snapshot.rootKey)
            .build(snapshot.rootKey)

    fun resolve(
        snapshot: XmlSnapshot,
        present: Boolean,
        value: String?,
        work: XmlSelectionWork,
    ): XmlNodeSelection = resolve(snapshot, describe(present, value, work), work)

    /** Performs the single lexical/escaping pass without lookup, fetching or cryptographic work. */
    fun describe(present: Boolean, value: String?, work: XmlSelectionWork): XmlParsedReference {
        work.selectionVisit()
        if (!present) rejectReference(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT)
        if (value == null) rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
        val mapped = XmlReferenceUri.map(value, work)
        if (mapped.isEmpty()) {
            return XmlParsedReference(XmlReferenceForm.DOCUMENT)
        }
        if (!mapped.startsWith('#')) rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        val fragment = XmlReferenceUri.decodeFragment(mapped.substring(1), work)
        return XmlReferenceParser.parse(fragment, work)
    }

    /** Resolves the already parsed descriptor; never decodes its URI a second time. */
    fun resolve(
        snapshot: XmlSnapshot,
        parsed: XmlParsedReference,
        work: XmlSelectionWork,
    ): XmlNodeSelection {
        val target =
            parsed.targetId?.let {
                snapshot.findId(it) ?: rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
            } ?: snapshot.documentKey
        return selection(snapshot = snapshot, target = target, form = parsed.form, work = work)
    }

    private fun selection(
        snapshot: XmlSnapshot,
        target: XmlNodeKey,
        form: XmlReferenceForm,
        work: XmlSelectionWork,
    ): XmlNodeSelection =
        XmlNodeSelection.Builder(
                snapshot = snapshot,
                work = work,
                areCommentsEligible =
                    form == XmlReferenceForm.XPOINTER_ROOT || form == XmlReferenceForm.XPOINTER_ID,
                referenceForm = form,
            )
            .includeSubtree(target)
            .build(target)
}
