package kotlinxmlsigner.internal.as4

import java.net.URI
import java.net.URISyntaxException
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected

internal fun parseAs4Uri(value: String, reason: Rejected): As4Uri =
    try {
        val uri = URI(value)
        As4Uri(
            scheme = uri.scheme,
            rawSchemeSpecificPart = uri.rawSchemeSpecificPart,
            rawFragment = uri.rawFragment,
            isAbsolute = uri.isAbsolute,
        )
    } catch (_: URISyntaxException) {
        rejectAs4(reason)
    }
