package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.CanonicalXmlVersion

/** A non-null prefix set selects Exclusive XML 1.0; null selects the inclusive version. */
internal data class CanonicalSelectionOptions(
    val inclusiveVersion: CanonicalXmlVersion = CanonicalXmlVersion.XML_1_0,
    val isIncludingComments: Boolean = false,
    val inclusiveNamespacePrefixes: Set<String>? = null,
    val maxOutputBytes: Int,
)
