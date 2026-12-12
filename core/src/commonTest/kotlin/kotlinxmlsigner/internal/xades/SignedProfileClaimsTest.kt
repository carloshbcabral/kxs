package kotlinxmlsigner.internal.xades

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.SignatureCheckState

private const val LOCAL = "2000-02-29T23:59:59.123456789"
private const val INVALID = "SIGNING_TIME_INVALID"
private const val OUTSIDE = "SIGNING_TIME_LEXICAL_OUTSIDE_SUBSET"
private const val GRAMMAR = "PROPERTY_GRAMMAR"
private const val TIME_LIMIT = 128
private const val MIME_LIMIT = 255

internal class SignedProfileClaimsTest {
    private val fixture = SignedProfileFixture()

    @Test
    fun acceptsCalendarBoundaries() {
        for (date in
            listOf(
                "0001-01-01",
                "2004-02-29",
                "1900-02-28",
                "2026-03-31",
                "2026-04-30",
                "2026-05-31",
                "2026-06-30",
                "2026-07-31",
                "2026-08-31",
                "2026-09-30",
                "2026-10-31",
                "2026-11-30",
                "9999-12-31",
            )) {
            val time = date + "T00:00:00Z"
            for (profile in XmlXadesProfile.entries) {
                accepts(time, profile)
            }
        }
    }

    @Test
    fun separatesZoneRequirements() {
        for (profile in XmlXadesProfile.entries) {
            for (zone in listOf("Z", "+00:00", "-00:00")) accepts(LOCAL + zone, profile)
        }
        accepts(LOCAL, XmlXadesProfile.CLASSIC_BES)
        rejectsBaseline(text = LOCAL, reason = "BASELINE_SIGNING_TIME_ZONE_MISSING")
        for (zone in listOf("+14:00", "-14:00", "+13:59", "-00:01")) {
            accepts(LOCAL + zone, XmlXadesProfile.CLASSIC_BES)
            rejectsBaseline(text = LOCAL + zone, reason = "BASELINE_SIGNING_TIME_NOT_UTC")
        }
    }

    @Test
    fun rejectsInvalidTimes() {
        for (time in
            listOf(
                "1900-02-29T00:00:00Z",
                "2001-02-29T00:00:00Z",
                "2000-00-01T00:00:00Z",
                "2000-13-01T00:00:00Z",
                "2001-01-00T00:00:00Z",
                "2001-04-31T00:00:00Z",
                "2001-01-01T24:00:00Z",
                "2001-01-01T12:60:00Z",
                "2001-01-01T12:00:60Z",
                "$LOCAL+14:01",
                "$LOCAL-15:00",
                "$LOCAL+01:60",
            )) {
            expectBoth(timeClaims(time), INVALID)
        }
        expectBoth(timeClaims("0000-01-01T00:00:00Z"), "SIGNING_TIME_YEAR_ZERO")
        for (time in listOf("2000-02-29", "${LOCAL}0Z", "${LOCAL}z")) {
            expectBoth(
                claims = timeClaims(time),
                reason = OUTSIDE,
                status = XmlXadesProfileStatus.UNSUPPORTED,
            )
        }
    }

    @Test
    fun limitsTextBeforeTrimming() {
        val atLimit = FIXTURE_SIGNING_TIME.padStart(TIME_LIMIT)
        for (profile in XmlXadesProfile.entries) accepts(atLimit, profile)
        expectBoth(timeClaims("$atLimit "), GRAMMAR)
        expectBoth(
            ProfileClaims(signingTimes = listOf(FIXTURE_SIGNING_TIME, FIXTURE_SIGNING_TIME)),
            "PROPERTY_CARDINALITY_OR_ORDER",
        )
        val missing = ProfileClaims(signingTimes = emptyList())
        val classic = inspect(missing, XmlXadesProfile.CLASSIC_BES)
        assertEquals(expected = XmlXadesProfileStatus.CONFORMS, actual = classic.assessment.status)
        assertNull(classic.claimedSigningTime)
        val baseline = inspect(missing, XmlXadesProfile.BASELINE_B_B)
        assertEquals(expected = XmlXadesProfileStatus.REJECTED, actual = baseline.assessment.status)
        assertEquals(
            expected = "BASELINE_SIGNING_TIME_MISSING",
            actual = baseline.assessment.reasonCode,
        )
    }

    @Test
    fun checksAuthenticatedMime() {
        val atLimit = "text/".padEnd(MIME_LIMIT, 'x')
        for (profile in XmlXadesProfile.entries) {
            val allowed = inspect(ProfileClaims(mimeType = atLimit), profile)
            assertEquals(
                expected = XmlXadesProfileStatus.CONFORMS,
                actual = allowed.assessment.status,
            )
            val absent = inspect(ProfileClaims(mimeType = null), profile)
            assertEquals(
                expected = XmlXadesProfileStatus.REJECTED,
                actual = absent.assessment.status,
            )
            val reason =
                if (profile == XmlXadesProfile.BASELINE_B_B) {
                    "BASELINE_MIME_TYPE_MISSING"
                } else {
                    "DATA_OBJECT_FORMAT_DESCRIPTION_MISSING"
                }
            assertEquals(expected = reason, actual = absent.assessment.reasonCode)
        }
        expectBoth(ProfileClaims(mimeType = atLimit + "x"), GRAMMAR)
        expectBoth(ProfileClaims(mimeType = " "), "EMPTY_MIME_TYPE")
        expectBoth(ProfileClaims(mimeType = "text/"), "MIME_TYPE_LEXICAL")
        expectBoth(
            claims = ProfileClaims(mimeType = "text/xml;a=\"\u007f\""),
            reason = "MIME_TYPE_LEXICAL_OUTSIDE_SUBSET",
            status = XmlXadesProfileStatus.UNSUPPORTED,
        )
    }

    private fun accepts(text: String, profile: XmlXadesProfile) {
        val result = inspect(timeClaims(text), profile)
        assertEquals(
            expected = XmlXadesProfileStatus.CONFORMS,
            actual = result.assessment.status,
            message = text,
        )
        assertEquals(expected = text.trim(), actual = result.claimedSigningTime)
        assertNull(result.assessment.reasonCode)
    }

    private fun rejectsBaseline(text: String, reason: String) {
        val result = inspect(timeClaims(text), XmlXadesProfile.BASELINE_B_B)
        assertEquals(expected = XmlXadesProfileStatus.REJECTED, actual = result.assessment.status)
        assertEquals(expected = reason, actual = result.assessment.reasonCode)
    }

    private fun expectBoth(
        claims: ProfileClaims,
        reason: String,
        status: XmlXadesProfileStatus = XmlXadesProfileStatus.REJECTED,
    ) {
        for (profile in XmlXadesProfile.entries) {
            val result = inspect(claims, profile)
            assertEquals(
                expected = reason,
                actual = result.assessment.reasonCode,
                message = "$profile $claims",
            )
            assertEquals(expected = status, actual = result.assessment.status)
        }
    }

    private fun inspect(
        claims: ProfileClaims,
        profile: XmlXadesProfile,
    ): XadesProfileInspectionResult {
        val xml = fixture.signed(choice = profile, claims = claims)
        val prepared = fixture.prepare(xml)
        val outcome = prepared.verifier.verify(prepared.signature, fixture.der, profile)
        assertEquals(expected = SignatureCheckState.VALID, actual = outcome.result.integrityState)
        assertEquals(expected = profile, actual = outcome.inspection.assessment.selected)
        return outcome.inspection
    }

    private fun timeClaims(text: String): ProfileClaims = ProfileClaims(signingTimes = listOf(text))
}
