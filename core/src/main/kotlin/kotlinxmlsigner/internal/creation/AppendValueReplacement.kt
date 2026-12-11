package kotlinxmlsigner.internal.creation

import java.util.Base64
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlText

/** Replaces only the new sibling's fixed-width value in the owned, parsed output template. */
internal class AppendValueReplacement(
    private val snapshot: XmlSnapshot,
    private val signature: XmlNodeKey,
    private val work: XmlSelectionWork,
) {
    fun replace(value: ByteArray): XmlDocument {
        work.checkpoint()
        if (snapshot.record(signature).parent != snapshot.rootKey) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        val root = snapshot.element(snapshot.rootKey)
        val signatureElement = snapshot.element(signature)
        val valueKey = SignatureTree(snapshot, work).elements(signature)[SIGNATURE_VALUE_INDEX]
        val originalValue = snapshot.element(valueKey)
        val encoded = Base64.getEncoder().encodeToString(value)
        work.checkpoint()
        val replacement = originalValue.copy(children = listOf(XmlText(encoded)))
        val signed =
            signatureElement.copy(
                children =
                    signatureElement.children.map { child ->
                        work.selectionVisit()
                        if (child === originalValue) replacement else child
                    },
            )
        val replacedRoot =
            root.copy(
                children =
                    root.children.map { child ->
                        work.selectionVisit()
                        if (child === signatureElement) signed else child
                    },
            )
        return snapshot.document.copy(
            children =
                snapshot.document.children.map { child ->
                    work.selectionVisit()
                    if (child === root) replacedRoot else child
                },
        )
    }

    private companion object {
        const val SIGNATURE_VALUE_INDEX: Int = 1
    }
}
