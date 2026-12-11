package kotlinxmlsigner.verification

private const val BOUNDARY_PART_04_ID_LIMIT: String = "ID_LIMIT"
private const val BOUNDARY_PART_04_INVALID_ID_POLICY: String = "INVALID_ID_POLICY"
private const val BOUNDARY_PART_04_MEASURE: String = "MEASURE"

/** Fixed synthetic vectors for the version 3 selection-boundary contract. */
internal val xmlSelectionBoundaryVectorsPart04: List<XmlSelectionBoundaryVector> =
    listOf(
        XmlSelectionBoundaryVector(
            id = "SB037",
            kind = XmlSelectionBoundaryKind.TEXT,
            variant = BOUNDARY_PART_04_MEASURE,
            numbers = listOf(20),
            utf16CodeUnits = listOf(55_296, 65),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "MALFORMED_REFERENCE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM3IiwibGFiZWwiOiJSZWplY3QgYSBoaWdoIHN1cnJvZ2F0ZSBmb2xsb3dlZCBieSBhIG5vbi1sb3cgdW5pdCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiVEVYVCIsInZhcmlhbnQiOiJNRUFTVVJFIiwibnVtYmVycyI6WzIwXSwidXRmMTZDb2RlVW5pdHMiOls1NTI5Niw2NV19LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwiY29udHJhY3QiOiJBIHByZXNlbnQgYnV0IGludmFsaWQgc3Vycm9nYXRlIHBhaXIgaXMgcmVqZWN0ZWQuIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjQ2LTQ3IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "6698bbdd017d09a272a82e9a96983248410ef73e7d475dd01ba04dc691b54f0c",
        ),
        XmlSelectionBoundaryVector(
            id = "SB038",
            kind = XmlSelectionBoundaryKind.TEXT,
            variant = BOUNDARY_PART_04_MEASURE,
            numbers = listOf(10, 10),
            utf16CodeUnits = listOf(65, 233, 8364, 55_357, 56_832),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM4IiwibGFiZWwiOiJBY2NlcHQgbWl4ZWQgb25lLXRvLWZvdXItYnl0ZSBzY2FsYXJzIGF0IGV4YWN0IFVURi04IGJ1ZGdldCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiVEVYVCIsInZhcmlhbnQiOiJNRUFTVVJFIiwibnVtYmVycyI6WzEwLDEwXSwidXRmMTZDb2RlVW5pdHMiOls2NSwyMzMsODM2NCw1NTM1Nyw1NjgzMl19LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJBU0NJSSBwbHVzIHR3by90aHJlZS9mb3VyLWJ5dGUgc2NhbGFycyBtZWFzdXJlcyBleGFjdGx5IHRlbiBieXRlcy4iLCJzb3VyY2VHYXAiOiJYbWxSZWZlcmVuY2VMaW1pdHMua3Q6NTUiLCJjb250cm9scyI6W119",
            bindingSha256 = "6d05f9749b87ba81a39b969bd3ff2e001940f6838975a29da16589dd054f115a",
        ),
        XmlSelectionBoundaryVector(
            id = "SB039",
            kind = XmlSelectionBoundaryKind.TEXT,
            variant = BOUNDARY_PART_04_MEASURE,
            numbers = listOf(9),
            utf16CodeUnits = listOf(65, 233, 8364, 55_357, 56_832),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "REFERENCE_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM5IiwibGFiZWwiOiJSZWplY3QgdGhlIG1peGVkIHNjYWxhcnMgb25lIGJ5dGUgYmVsb3cgdGhlaXIgVVRGLTggc2l6ZSIsIm9wZXJhdGlvbiI6eyJraW5kIjoiVEVYVCIsInZhcmlhbnQiOiJNRUFTVVJFIiwibnVtYmVycyI6WzldLCJ1dGYxNkNvZGVVbml0cyI6WzY1LDIzMyw4MzY0LDU1MzU3LDU2ODMyXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiUkVGRVJFTkNFX0xJTUlUIn0sImNvbnRyYWN0IjoiVVRGLTggYnl0ZSBib3VuZHMgYXJlIG5vdCBVVEYtMTYgY29kZS11bml0IGNvdW50cy4iLCJzb3VyY2VHYXAiOiJYbWxSZWZlcmVuY2VMaW1pdHMua3Q6NTUiLCJjb250cm9scyI6WyJTQjAzOCIsIlIwNTctUjA1OCBVUkkgYnl0ZSBjYXNlcyByZXVzZWQiXX0=",
            bindingSha256 = "03b7863a26efd0b4c17b535c5ab1bdf90156b49990792c9f244cddb8e50f2550",
        ),
        XmlSelectionBoundaryVector(
            id = "SB040",
            kind = XmlSelectionBoundaryKind.TEXT,
            variant = BOUNDARY_PART_04_MEASURE,
            numbers = listOf(0),
            utf16CodeUnits = listOf(55_296, 65),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "MALFORMED_REFERENCE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQwIiwibGFiZWwiOiJSZWplY3QgbWFsZm9ybWVkIFVURi0xNiBiZWZvcmUgYnl0ZS1idWRnZXQgY2xhc3NpZmljYXRpb24iLCJvcGVyYXRpb24iOnsia2luZCI6IlRFWFQiLCJ2YXJpYW50IjoiTUVBU1VSRSIsIm51bWJlcnMiOlswXSwidXRmMTZDb2RlVW5pdHMiOls1NTI5Niw2NV19LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwiY29udHJhY3QiOiJBIG1hbGZvcm1lZCBpbnB1dCBpcyBub3Qgc2lsZW50bHkgcmVjbGFzc2lmaWVkIGFzIG1lcmVseSBvdmVyLWJ1ZGdldC4iLCJzb3VyY2VHYXAiOiJYbWxSZWZlcmVuY2VMaW1pdHMua3Q6NDYtNTUiLCJjb250cm9scyI6W119",
            bindingSha256 = "671332641ae9ff7d80699e1cc10e627a71fe6ea16570ff1ad663ede40c1772db",
        ),
        XmlSelectionBoundaryVector(
            id = "SB041",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "REGISTRY_ZERO",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_ID_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQxIiwibGFiZWwiOiJSZWplY3QgYSByZWdpc3RyYXRpb24gd2hlbiByZWdpc3RyeSBjYXBhY2l0eSBpcyB6ZXJvIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJQT0xJQ1kiLCJ2YXJpYW50IjoiUkVHSVNUUllfWkVSTyIsIm51bWJlcnMiOlswXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJJRF9MSU1JVCJ9LCJjb250cmFjdCI6IlJlZ2lzdHJ5IGNvdW50IGlzIGVuZm9yY2VkIGJlZm9yZSBhY2NlcHRpbmcgYSBwaHlzaWNhbCByZWdpc3RyYXRpb24uIiwic291cmNlR2FwIjoiWG1sU25hcHNob3RJZFBvbGljeS5rdDozNyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "288df951a0d8f3fa6a46cfb5d3bf00077896411dce4c79d48a40e425481c74eb",
        ),
        XmlSelectionBoundaryVector(
            id = "SB042",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "REGISTRY_DUPLICATE",
            numbers = listOf(1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_ID_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQyIiwibGFiZWwiOiJDaGFyZ2UgZHVwbGljYXRlIHBoeXNpY2FsIHJlZ2lzdHJhdGlvbnMgdG8gcmVnaXN0cnkgY2FwYWNpdHkiLCJvcGVyYXRpb24iOnsia2luZCI6IlBPTElDWSIsInZhcmlhbnQiOiJSRUdJU1RSWV9EVVBMSUNBVEUiLCJudW1iZXJzIjpbMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiSURfTElNSVQifSwiY29udHJhY3QiOiJEZWR1cGxpY2F0aW9uIG9mIG1hcCBrZXlzIGNhbm5vdCBkZWZlYXQgdGhlIHJlZ2lzdHJhdGlvbi1jb3VudCBsaW1pdC4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdElkUG9saWN5Lmt0OjM3IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "915d361a04d9da16b995860107d9d3db88046bb52b9be35cf1eae8b51d1a49bd",
        ),
        XmlSelectionBoundaryVector(
            id = "SB043",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "WRONG_XML_ID",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_INVALID_ID_POLICY,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQzIiwibGFiZWwiOiJSZWplY3QgWE1MX0lEIHBvbGljeSBvbiBhIG5vbi14bWw6aWQgcmVnaXN0cmF0aW9uIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJQT0xJQ1kiLCJ2YXJpYW50IjoiV1JPTkdfWE1MX0lEIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiSU5WQUxJRF9JRF9QT0xJQ1kifSwiY29udHJhY3QiOiJYTUwgSUQgd2hpdGVzcGFjZSBzZW1hbnRpY3MgYXJlIHJlc2VydmVkIGZvciB4bWw6aWQuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3RJZFBvbGljeS5rdDo0OCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "8f89267e9e89346cd708bd65a84b2d54b8e6ddac8bf4b365e208f55813fe9096",
        ),
        XmlSelectionBoundaryVector(
            id = "SB044",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "BAD_NAME",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_INVALID_ID_POLICY,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ0IiwibGFiZWwiOiJSZWplY3QgYSByZWdpc3RyYXRpb24gbG9jYWwgbmFtZSBjb250YWluaW5nIGEgY29sb24iLCJvcGVyYXRpb24iOnsia2luZCI6IlBPTElDWSIsInZhcmlhbnQiOiJCQURfTkFNRSIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6IklOVkFMSURfSURfUE9MSUNZIn0sImNvbnRyYWN0IjoiQSByZWdpc3RyYXRpb24gbXVzdCB1c2UgYW4gTkNOYW1lLCB3aXRoIHNhZmUgZGlhZ25vc3RpY3MuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3RJZFBvbGljeS5rdDo0NCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "5ab6092601e85999870afd017732fd036422d03e119a7304f9383c3189a101ca",
        ),
        XmlSelectionBoundaryVector(
            id = "SB045",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "BAD_NAMESPACE_UTF16",
            numbers = emptyList(),
            utf16CodeUnits = listOf(56_320),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_INVALID_ID_POLICY,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ1IiwibGFiZWwiOiJSZWplY3QgbWFsZm9ybWVkIG5hbWVzcGFjZSB0ZXh0IGluIGEgcmVnaXN0cmF0aW9uIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJQT0xJQ1kiLCJ2YXJpYW50IjoiQkFEX05BTUVTUEFDRV9VVEYxNiIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6WzU2MzIwXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiSU5WQUxJRF9JRF9QT0xJQ1kifSwiY29udHJhY3QiOiJDb25maWd1cmF0aW9uIHRleHQgcmVjZWl2ZXMgc3RyaWN0IFVURi0xNi9VVEYtOCB2YWxpZGF0aW9uIGluZGVwZW5kZW50bHkgZnJvbSBYTUwgcGFyc2luZy4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdElkUG9saWN5Lmt0OjQxLTQ0IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "179c81b2276aff0b1ce9f5e5d80115a207d3300ee98dce16ff54e02c62e902a4",
        ),
        XmlSelectionBoundaryVector(
            id = "SB046",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "NAME_BYTES",
            numbers = listOf(4, 3),
            utf16CodeUnits = listOf(233, 233),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_ID_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ2IiwibGFiZWwiOiJBY2NlcHQgYSBmb3VyLWJ5dGUgcmVnaXN0cmF0aW9uIG5hbWUgdGhlbiByZWplY3QgaXQgYXQgYSB0aHJlZS1ieXRlIGNhcGFjaXR5Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJQT0xJQ1kiLCJ2YXJpYW50IjoiTkFNRV9CWVRFUyIsIm51bWJlcnMiOls0LDNdLCJ1dGYxNkNvZGVVbml0cyI6WzIzMywyMzNdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJJRF9MSU1JVCJ9LCJjb250cmFjdCI6IlRoZSBzYW1lIHZhbGlkIFVuaWNvZGUgTkNOYW1lIGlzIGFjY2VwdGVkIGF0IGl0cyBleGFjdCBmb3VyLWJ5dGUgY2FwYWNpdHksIHRoZW4gcmVqZWN0ZWQgYXQgdGhyZWUgYnl0ZXMgdXNpbmcgYSBmcmVzaCBwb2xpY3kuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3RJZFBvbGljeS5rdDo2OSIsImNvbnRyb2xzIjpbIldpdGhpbi1jYXNlIHBvc2l0aXZlIGNvbnRyb2w6IHNhbWUgbmFtZSBhbmQgZW1wdHkgbmFtZXNwYWNlIHdpdGggY2FwYWNpdHkgZm91ciJdfQ==",
            bindingSha256 = "06779846d0ba01a75cb7aa12cde398e5ae37292bf661e9e0a5731915c99642a0",
        ),
        XmlSelectionBoundaryVector(
            id = "SB047",
            kind = XmlSelectionBoundaryKind.POLICY,
            variant = "EXPLICIT_XML_ID",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ3IiwibGFiZWwiOiJFeHBsaWNpdCB4bWw6aWQga2VlcHMgWE1MX0lEIHNlbWFudGljcyB3aGVuIGF1dG8gcHJvY2Vzc2luZyBpcyBkaXNhYmxlZCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiUE9MSUNZIiwidmFyaWFudCI6IkVYUExJQ0lUX1hNTF9JRCIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJBbiBleHBsaWNpdGx5IHJlZ2lzdGVyZWQgeG1sOmlkIGNhbm5vdCBvcHQgb3V0IG9mIGl0cyBYTUwgSUQgdmFsdWUgcG9saWN5IGJ5IHJlcXVlc3RpbmcgRVhBQ1RfTkNOQU1FLiIsInNvdXJjZUdhcCI6IlhtbFNuYXBzaG90SWRQb2xpY3kua3Q6NTEtNTgiLCJjb250cm9scyI6WyJSMDY5IGF1dG8tcGx1cy1leHBsaWNpdCBwaHlzaWNhbC1jbGFpbSBjYXNlIHJldXNlZCJdfQ==",
            bindingSha256 = "9f77961533740a06b3960f929d60a7b77fda4626cf05b6442ef9a59676c7936a",
        ),
        XmlSelectionBoundaryVector(
            id = "SB048",
            kind = XmlSelectionBoundaryKind.ID,
            variant = "NORMALIZE",
            numbers = listOf(3),
            utf16CodeUnits = listOf(233, 233),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_04_ID_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ4IiwibGFiZWwiOiJSZWplY3QgYSB2YWxpZCBtdWx0aWJ5dGUgSUQgb25lIGJ5dGUgYmV5b25kIGl0cyBidWRnZXQiLCJvcGVyYXRpb24iOnsia2luZCI6IklEIiwidmFyaWFudCI6Ik5PUk1BTElaRSIsIm51bWJlcnMiOlszXSwidXRmMTZDb2RlVW5pdHMiOlsyMzMsMjMzXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiSURfTElNSVQifSwiY29udHJhY3QiOiJJRCB2YWx1ZSB2YWxpZGF0aW9uIGVuZm9yY2VzIGV4YWN0IFVURi04IGJ5dGVzIGluZGVwZW5kZW50bHkgb2YgcmVnaXN0cnkgdGV4dC4iLCJzb3VyY2VHYXAiOiJYbWxJZEluZGV4Lmt0Ojc3IiwiY29udHJvbHMiOlsiUjA1OS1SMDYwIElEIGJ1ZGdldCBjYXNlcyByZXVzZWQiXX0=",
            bindingSha256 = "c4da79e3eb5cd14aa93286edd8d61993c6921fb32e378a06e47fca5a01de15b7",
        ),
    )
