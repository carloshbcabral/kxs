package kotlinxmlsigner.internal.xades

import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlXadesProfile

private const val DATE_COMPONENT_CHARACTERS = 10

/** Validate the calendar and offset only after the profile's lexical checks. */
internal fun validateSigningTime(text: String, profile: XmlXadesProfile) {
    try {
        if (
            text.endsWith('Z') ||
                text.drop(DATE_COMPONENT_CHARACTERS).contains('+') ||
                text.drop(DATE_COMPONENT_CHARACTERS).contains('-')
        ) {
            val time = OffsetDateTime.parse(text)
            if (profile == XmlXadesProfile.BASELINE_B_B && time.offset.totalSeconds != 0) {
                semanticReject("BASELINE_SIGNING_TIME_NOT_UTC")
            }
        } else {
            LocalDateTime.parse(text)
            if (profile == XmlXadesProfile.BASELINE_B_B) {
                semanticReject("BASELINE_SIGNING_TIME_ZONE_MISSING")
            }
        }
    } catch (_: DateTimeParseException) {
        semanticReject("SIGNING_TIME_INVALID")
    }
}
