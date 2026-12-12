package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesProfile

private val signingTimePattern =
    Regex(
        """([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})?""",
    )

/** Check the supported XML Schema dateTime subset without normalizing the signed claim. */
internal fun validateSigningTime(text: String, profile: XmlXadesProfile) {
    if (text.startsWith("0000-")) semanticReject("SIGNING_TIME_YEAR_ZERO")
    val match =
        signingTimePattern.matchEntire(text)
            ?: semanticUnsupported("SIGNING_TIME_LEXICAL_OUTSIDE_SUBSET")
    val (date, clock, zone) = match.destructured
    if (!validDate(date) || !validClock(clock) || !validZone(zone)) {
        semanticReject("SIGNING_TIME_INVALID")
    }
    if (profile == XmlXadesProfile.BASELINE_B_B) {
        when (zone) {
            "" -> semanticReject("BASELINE_SIGNING_TIME_ZONE_MISSING")
            "Z",
            "+00:00",
            "-00:00" -> Unit
            else -> semanticReject("BASELINE_SIGNING_TIME_NOT_UTC")
        }
    }
}

// All components are fixed-width ASCII digits after the lexical check.
private fun validDate(date: String): Boolean {
    val (year, month, day) = date.split('-')
    val lastDay =
        when (month) {
            "02" -> if (isLeapYear(year.toInt())) "29" else "28"
            "04",
            "06",
            "09",
            "11" -> "30"
            "01",
            "03",
            "05",
            "07",
            "08",
            "10",
            "12" -> "31"
            else -> return false
        }
    return day in "01"..lastDay
}

private fun isLeapYear(year: Int): Boolean {
    val century = 100
    val cycle = 400
    val interval = 4
    return year % interval == 0 && (year % century != 0 || year % cycle == 0)
}

private fun validClock(clock: String): Boolean {
    val (hour, minute, second) = clock.split(':')
    return hour <= "23" && minute <= "59" && second <= "59"
}

private fun validZone(zone: String): Boolean {
    if (zone.isEmpty() || zone == "Z") return true
    val (hour, minute) = zone.drop(1).split(':')
    return if (hour == "14") minute == "00" else hour < "14" && minute <= "59"
}
