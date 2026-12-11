package kotlinxmlsigner.internal.detached

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.rejectReference

/**
 * Conservative absolute ASCII URI admission; parsing never selects an I/O handler or rewrites it.
 */
internal object DetachedReferenceUri {
    private const val ASCII_MAXIMUM: Int = 0x7F
    private const val SPACE: Int = 0x20

    fun require(value: String, work: XmlSelectionWork): String {
        XmlReferenceText.measure(
            text = value,
            maximum = work.limits.maxUriUtf8Bytes,
            limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
            invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
            checkpoint = work.checkpoint,
        )
        if (value.isEmpty()) unsupported()
        for (character in value) {
            work.selectionVisit()
            if (
                (character.code < SPACE && character !in "\t\n\r") ||
                    character.code == ASCII_MAXIMUM
            ) {
                malformed()
            }
            if (character.code > ASCII_MAXIMUM || character in " \t\n\r#") unsupported()
        }
        val parsed =
            try {
                URI(value)
            } catch (_: URISyntaxException) {
                malformed()
            }
        if (!parsed.isAbsolute || parsed.rawFragment != null) unsupported()
        return value
    }

    private fun unsupported(): Nothing =
        rejectReference(XmlReferenceRejection.UNSUPPORTED_REFERENCE)

    private fun malformed(): Nothing = rejectReference(XmlReferenceRejection.MALFORMED_REFERENCE)
}
