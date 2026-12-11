package kotlinxmlsigner.verification

private const val BOUNDARY_PART_05_MALFORMED_XML: String = "MALFORMED_XML"

/** Fixed synthetic vectors for the version 3 selection-boundary contract. */
internal val xmlSelectionBoundaryVectorsPart05: List<XmlSelectionBoundaryVector> =
    listOf(
        XmlSelectionBoundaryVector(
            id = "SB049",
            kind = XmlSelectionBoundaryKind.ID,
            variant = "NORMALIZE",
            numbers = listOf(20),
            utf16CodeUnits = listOf(56_320),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "INVALID_ID",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDQ5IiwibGFiZWwiOiJSZWplY3QgbWFsZm9ybWVkIFVURi0xNiBJRCB0ZXh0IHdpdGhvdXQgbGVha2luZyB0aGUgc3VwcGxpZWQgdmFsdWUiLCJvcGVyYXRpb24iOnsia2luZCI6IklEIiwidmFyaWFudCI6Ik5PUk1BTElaRSIsIm51bWJlcnMiOlsyMF0sInV0ZjE2Q29kZVVuaXRzIjpbNTYzMjBdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJJTlZBTElEX0lEIn0sImNvbnRyYWN0IjoiSUQgbm9ybWFsaXphdGlvbiBwcmVzZXJ2ZXMgYSBzYWZlIHJlYXNvbiBhbmQgbmV2ZXIgc3Vic3RpdHV0ZXMgbWFsZm9ybWVkIGlucHV0LiIsInNvdXJjZUdhcCI6IlhtbElkSW5kZXgua3Q6NzctODkiLCJjb250cm9scyI6W119",
            bindingSha256 = "15397cb54138897832aa69acc2bf07473340a101a23c85444a4b101ff4d9e229",
        ),
        XmlSelectionBoundaryVector(
            id = "SB050",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "EMPTY",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDUwIiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIGRvY3VtZW50IHdpdGggbm8gcm9vdCBlbGVtZW50Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJET0NVTUVOVCIsInZhcmlhbnQiOiJFTVBUWSIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiWE1MIiwiY29kZSI6Ik1BTEZPUk1FRF9YTUwifSwiY29udHJhY3QiOiJJbnRlcm5hbCBpbmZvc2V0IGJ1aWxkZXJzIG11c3Qgc3RpbGwgcHJvZHVjZSBleGFjdGx5IG9uZSBkb2N1bWVudCBlbGVtZW50LiIsInNvdXJjZUdhcCI6IlhtbFNuYXBzaG90Lmt0OjE3OCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "8216180305fedd7a5b8ad28ddd8baac924e30aa0ff107e79fd07f4e1bafdbd61",
        ),
        XmlSelectionBoundaryVector(
            id = "SB051",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "TWO_ROOTS",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDUxIiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIGRvY3VtZW50IHdpdGggdHdvIHJvb3RzIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJET0NVTUVOVCIsInZhcmlhbnQiOiJUV09fUk9PVFMiLCJudW1iZXJzIjpbXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlhNTCIsImNvZGUiOiJNQUxGT1JNRURfWE1MIn0sImNvbnRyYWN0IjoiTm8gc25hcHNob3QgaXMgcHVibGlzaGVkIGZvciBhIG11bHRpLXJvb3QgaW5mb3NldC4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdC5rdDoxNzgiLCJjb250cm9scyI6W119",
            bindingSha256 = "26e677f90fa35328af1e9ee2fca2f1230bfe4780dfb54042cb5ce8fcffec7dcd",
        ),
        XmlSelectionBoundaryVector(
            id = "SB052",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "OUTSIDE_TEXT",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDUyIiwibGFiZWwiOiJSZWplY3Qgbm9uLXdoaXRlc3BhY2UgZG9jdW1lbnQtbGV2ZWwgdGV4dCBmcm9tIGEgYnVpbGRlciIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiT1VUU0lERV9URVhUIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiTUFMRk9STUVEX1hNTCJ9LCJjb250cmFjdCI6IkJ5cGFzc2luZyB0aGUgcGFyc2VyIGRvZXMgbm90IHBlcm1pdCBpbnZhbGlkIGRvY3VtZW50IHRleHQuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3ROb3JtYWxpemF0aW9uLmt0OjIwNCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "d889e2379ab02c7e687b60cfe0fc719052b2f73c76eff8021ceea4b9dc6d53e9",
        ),
        XmlSelectionBoundaryVector(
            id = "SB053",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "COMMENT_DASH",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDUzIiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIGNvbW1lbnQgZW5kaW5nIGluIGEgZGFzaCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiQ09NTUVOVF9EQVNIIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiTUFMRk9STUVEX1hNTCJ9LCJjb250cmFjdCI6IkJ1aWxkZXIgbm9kZXMgcmVjZWl2ZSBjb21tZW50IGdyYW1tYXIgdmFsaWRhdGlvbiBiZWZvcmUgc25hcHNob3QgcHVibGljYXRpb24uIiwic291cmNlR2FwIjoiWG1sU25hcHNob3ROb3JtYWxpemF0aW9uLmt0OjExMyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "ae3b3ecdb7f5935c9969cd5c83689067beeb372e75b66fbc6afd757de7252023",
        ),
        XmlSelectionBoundaryVector(
            id = "SB054",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "PI_XML",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU0IiwibGFiZWwiOiJSZWplY3QgYSByZXNlcnZlZCBtaXhlZC1jYXNlIFhNTCBwcm9jZXNzaW5nLWluc3RydWN0aW9uIHRhcmdldCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiUElfWE1MIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiTUFMRk9STUVEX1hNTCJ9LCJjb250cmFjdCI6IlJlc2VydmVkIFhNTCBQSSB0YXJnZXRzIHJlbWFpbiBmb3JiaWRkZW4gZm9yIGJ1aWxkZXIgaW5wdXQuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3ROb3JtYWxpemF0aW9uLmt0OjEyMyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "7c428929b372924161dc181452b7ec2393bb64561653c6df3bb5927710365814",
        ),
        XmlSelectionBoundaryVector(
            id = "SB055",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "PI_END",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = BOUNDARY_PART_05_MALFORMED_XML,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU1IiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIHByb2Nlc3NpbmcgaW5zdHJ1Y3Rpb24gY29udGFpbmluZyBpdHMgdGVybWluYXRvciIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiUElfRU5EIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiTUFMRk9STUVEX1hNTCJ9LCJjb250cmFjdCI6IkJ1aWxkZXIgZGF0YSBjYW5ub3QgaW5qZWN0IGFuIGluc3RydWN0aW9uIHRlcm1pbmF0b3IuIiwic291cmNlR2FwIjoiWG1sU25hcHNob3ROb3JtYWxpemF0aW9uLmt0OjEyMyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "fc3d25af48493c27315d8ebb24c1227e539750a0e55a1713eb9baae4d599683c",
        ),
        XmlSelectionBoundaryVector(
            id = "SB056",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "ATTRIBUTES_ZERO",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = "ATTRIBUTE_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU2IiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIG9yZGluYXJ5IGF0dHJpYnV0ZSBhdCBjYXBhY2l0eSB6ZXJvIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJET0NVTUVOVCIsInZhcmlhbnQiOiJBVFRSSUJVVEVTX1pFUk8iLCJudW1iZXJzIjpbMF0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiQVRUUklCVVRFX0xJTUlUIn0sImNvbnRyYWN0IjoiQXR0cmlidXRlIGxpbWl0cyBhbHNvIGFwcGx5IG9uIHRoZSBub24tcGFyc2VyIGJ1aWxkZXIgcGF0aC4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdE5vcm1hbGl6YXRpb24ua3Q6MTM1IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "315306c7ebfaa74f9b541bf0ab986f44555ae75caa0f80a303584af6c28b36b1",
        ),
        XmlSelectionBoundaryVector(
            id = "SB057",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "NAMESPACES_ZERO",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = "NAMESPACE_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU3IiwibGFiZWwiOiJSZWplY3QgYSBidWlsZGVyIG5hbWVzcGFjZSBkZWNsYXJhdGlvbiBhdCBjYXBhY2l0eSB6ZXJvIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJET0NVTUVOVCIsInZhcmlhbnQiOiJOQU1FU1BBQ0VTX1pFUk8iLCJudW1iZXJzIjpbMF0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJYTUwiLCJjb2RlIjoiTkFNRVNQQUNFX0xJTUlUIn0sImNvbnRyYWN0IjoiTmFtZXNwYWNlIGRlY2xhcmF0aW9uIGxpbWl0cyBhcHBseSBiZWZvcmUgdGhlIG93bmVkIGNvcHkgaXMgcHVibGlzaGVkLiIsInNvdXJjZUdhcCI6IlhtbFNuYXBzaG90Tm9ybWFsaXphdGlvbi5rdDoxNDMiLCJjb250cm9scyI6W119",
            bindingSha256 = "31c565558c1226ff696ae5dd68591f26cd79695f2ee5c3dc62113207cbd36403",
        ),
        XmlSelectionBoundaryVector(
            id = "SB058",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "WIRE_TEXT",
            numbers = listOf(3),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU4IiwibGFiZWwiOiJBY2NlcHQgdGhlIGJ1aWxkZXIgbG9naWNhbCBVVEYtOCBsb3dlciBib3VuZCBhdCB0aHJlZSBieXRlcyIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiV0lSRV9URVhUIiwibnVtYmVycyI6WzNdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJGb3IgbmFtZSByIHBsdXMgdGV4dCBlLWFjdXRlLCB0aGUgZG9jdW1lbnRlZCBidWlsZGVyIGxvd2VyLWJvdW5kIGJ1ZGdldCBpcyB0aHJlZSBieXRlczsgdGhpcyBpcyBub3Qgc2VyaWFsaXplZCBYTUwgc2l6ZS4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdFdpcmVCdWRnZXQua3Q6NTUiLCJjb250cm9scyI6W119",
            bindingSha256 = "56a58245a744ef855e263ef6f62a576f2da20e04bb7c78c4d4955ef38d3019f8",
        ),
        XmlSelectionBoundaryVector(
            id = "SB059",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "WIRE_TEXT",
            numbers = listOf(2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = "INPUT_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDU5IiwibGFiZWwiOiJSZWplY3QgdGhhdCBidWlsZGVyIGxvd2VyIGJvdW5kIGF0IHR3byBieXRlcyIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiV0lSRV9URVhUIiwibnVtYmVycyI6WzJdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiWE1MIiwiY29kZSI6IklOUFVUX0xJTUlUIn0sImNvbnRyYWN0IjoiQnVpbGRlciBsb3dlci1ib3VuZCBvdmVyZmxvdyBtYXBzIHRvIHRoZSBwdWJsaWMgSU5QVVRfTElNSVQgcmVhc29uLiIsInNvdXJjZUdhcCI6IlhtbFNuYXBzaG90V2lyZUJ1ZGdldC5rdDo1NSIsImNvbnRyb2xzIjpbIlNCMDU4Il19",
            bindingSha256 = "93a483457fe8a0749ef1e9c3cf63dfba5132f38be8c38a47534f39a4c6eaa58d",
        ),
        XmlSelectionBoundaryVector(
            id = "SB060",
            kind = XmlSelectionBoundaryKind.DOCUMENT,
            variant = "BAD_UTF16",
            numbers = emptyList(),
            utf16CodeUnits = listOf(55_296, 65),
            expectedKind = XmlSelectionBoundaryExpectedKind.XML,
            expectedCode = "INVALID_CHARACTER",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDYwIiwibGFiZWwiOiJSZWplY3QgbWFsZm9ybWVkIGJ1aWxkZXIgdGV4dCB3aXRoIHRoZSBwdWJsaWMgY2hhcmFjdGVyIHJlYXNvbiIsIm9wZXJhdGlvbiI6eyJraW5kIjoiRE9DVU1FTlQiLCJ2YXJpYW50IjoiQkFEX1VURjE2IiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbNTUyOTYsNjVdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlhNTCIsImNvZGUiOiJJTlZBTElEX0NIQVJBQ1RFUiJ9LCJjb250cmFjdCI6Ik1hbGZvcm1lZCB0ZXh0IGlzIHJlamVjdGVkIGFzIElOVkFMSURfQ0hBUkFDVEVSIGJlZm9yZSBhIHNuYXBzaG90IGlzIHB1Ymxpc2hlZC4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdFdpcmVCdWRnZXQua3Q6NTUiLCJjb250cm9scyI6W119",
            bindingSha256 = "9d0141417c8da11410ab85a5602f04617ba643bc0b3f388d137dd1c6a4c5b7d8",
        ),
    )
