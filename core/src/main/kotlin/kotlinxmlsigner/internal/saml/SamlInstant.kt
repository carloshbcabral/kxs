package kotlinxmlsigner.internal.saml

import kotlin.time.Instant
import kotlinxmlsigner.internal.time.parseXmlInstant

private const val MAXIMUM_INSTANT_CHARACTERS = 64

/** Keep SAML's signed year rules and bounded timestamp length. */
internal fun parseSamlInstant(value: String): Instant? {
    if (value.length > MAXIMUM_INSTANT_CHARACTERS || hasNegativeZeroYear(value)) return null
    return parseXmlInstant(value)
}

// Keep the sign significant. Kotlin time otherwise accepts -0000 as the year 0000.
private fun hasNegativeZeroYear(value: String): Boolean =
    value.startsWith('-') && value.drop(1).substringBefore('-').all { it == '0' }
