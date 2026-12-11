package kotlinxmlsigner.internal.xml

import java.net.URI
import java.net.URISyntaxException

/** The Android syntax check is isolated from XML namespace binding rules. */
internal fun isAbsoluteNamespaceUri(uri: String): Boolean =
    try {
        URI(uri).isAbsolute
    } catch (_: URISyntaxException) {
        false
    }
