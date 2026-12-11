package kotlinxmlsigner.verification

private const val BOUNDARY_PART_03_LOCATION_MISMATCH: String = "LOCATION_MISMATCH"

/** Fixed synthetic vectors for the version 3 selection-boundary contract. */
internal val xmlSelectionBoundaryVectorsPart03: List<XmlSelectionBoundaryVector> =
    listOf(
        XmlSelectionBoundaryVector(
            id = "SB025",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "INCLUDE_EXCLUDE",
            numbers = listOf(1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "SELECTION_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI1IiwibGFiZWwiOiJSZWplY3QgYSBkaXN0aW5jdCBleGNsdXNpb24tc2V0IGNsYWltIGJleW9uZCBidWRnZXQgb25lIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJBVE9NUyIsInZhcmlhbnQiOiJJTkNMVURFX0VYQ0xVREUiLCJudW1iZXJzIjpbMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiU0VMRUNUSU9OX0xJTUlUIn0sImNvbnRyYWN0IjoiSW5jbHVkZWQgYW5kIGV4Y2x1ZGVkIHNldHMgY29uc3VtZSBzZXBhcmF0ZSBzdG9yZWQtYXRvbSBzbG90czsgbm8gc2VsZWN0aW9uIGlzIHJldHVybmVkIGFmdGVyIGZhaWx1cmUuIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDoxODctMTg4IiwiY29udHJvbHMiOlsiU0IwMjYiXX0=",
            bindingSha256 = "fbe598226eb9cb28a4200ee3e07dbf59c79abd73bc7110ee0069daa8e94d1360",
        ),
        XmlSelectionBoundaryVector(
            id = "SB026",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "INCLUDE_EXCLUDE",
            numbers = listOf(2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI2IiwibGFiZWwiOiJBY2NlcHQgdHdvIGF0b20tc2V0IGNsYWltcyBhbmQgbGV0IGV4Y2x1c2lvbiB3aW4iLCJvcGVyYXRpb24iOnsia2luZCI6IkFUT01TIiwidmFyaWFudCI6IklOQ0xVREVfRVhDTFVERSIsIm51bWJlcnMiOlsyXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFDQ0VQVCIsImNvZGUiOiJOT05FIn0sImNvbnRyYWN0IjoiVGhlIHNhbWUgaWRlbnRpdHkgaW4gaW5jbHVkZWQvZXhjbHVkZWQgc2V0cyBjb3N0cyB0d28gc2xvdHMgYW5kIGlzIGV4Y2x1ZGVkLiIsInNvdXJjZUdhcCI6IlhtbE5vZGVTZWxlY3Rpb24ua3Q6MTg3LTE4OCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "db0e0dbd3971944c2c4991ac9d04ad8d7036eb7173d98b999b063a6d132941d7",
        ),
        XmlSelectionBoundaryVector(
            id = "SB027",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "DUPLICATE_SUBTREE",
            numbers = listOf(1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI3IiwibGFiZWwiOiJEbyBub3QgY2hhcmdlIGFuIGlkZW50aWNhbCBzdWJ0cmVlIHJvb3QgdHdpY2UiLCJvcGVyYXRpb24iOnsia2luZCI6IkFUT01TIiwidmFyaWFudCI6IkRVUExJQ0FURV9TVUJUUkVFIiwibnVtYmVycyI6WzFdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJEdXBsaWNhdGUgc3VidHJlZSBpbmNsdXNpb24gcHJlc2VydmVzIGRlc2NlbmRhbnQgbWVtYmVyc2hpcCB3aXRoaW4gYnVkZ2V0IG9uZS4iLCJzb3VyY2VHYXAiOiJYbWxOb2RlU2VsZWN0aW9uLmt0OjE4Ny0xODgiLCJjb250cm9scyI6W119",
            bindingSha256 = "90c87f21afdc449cd2afda6319079eddd9117923486d814e707361f1239cfc74",
        ),
        XmlSelectionBoundaryVector(
            id = "SB028",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "TEXT_SUBTREE",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "INVALID_KEY",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI4IiwibGFiZWwiOiJSZWplY3QgYSB0ZXh0IGtleSBhcyBhIHN1YnRyZWUgcm9vdCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiQVRPTVMiLCJ2YXJpYW50IjoiVEVYVF9TVUJUUkVFIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiSU5WQUxJRF9LRVkifSwiY29udHJhY3QiOiJPbmx5IGRvY3VtZW50L2VsZW1lbnQgaWRlbnRpdGllcyBtYXkgYmUgaW5jbHVkZWQgYXMgc3VidHJlZSByb290cy4iLCJzb3VyY2VHYXAiOiJYbWxOb2RlU2VsZWN0aW9uLmt0OjEyNCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "8af0151fa7ff2e16dab71e4357af1040dbafa8945d1c24ae2b447a2f237a266c",
        ),
        XmlSelectionBoundaryVector(
            id = "SB029",
            kind = XmlSelectionBoundaryKind.PRUNE,
            variant = "FIRST",
            numbers = listOf(1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "SELECTION_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI5IiwibGFiZWwiOiJSZWplY3QgcHJ1bmluZyB3aGVuIHRoZSBhdG9tIGJ1ZGdldCBpcyBhbHJlYWR5IGZ1bGwiLCJvcGVyYXRpb24iOnsia2luZCI6IlBSVU5FIiwidmFyaWFudCI6IkZJUlNUIiwibnVtYmVycyI6WzFdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6IlNFTEVDVElPTl9MSU1JVCJ9LCJjb250cmFjdCI6IndpdGhvdXRTdWJ0cmVlIGZhaWx1cmUgcHJlc2VydmVzIHRoZSBpbW11dGFibGUgb3JpZ2luYWwgc2VsZWN0aW9uOyBubyBuZXcgc2VsZWN0aW9uIGlzIHJldHVybmVkLiIsInNvdXJjZUdhcCI6IlhtbE5vZGVTZWxlY3Rpb24ua3Q6NjIiLCJjb250cm9scyI6W119",
            bindingSha256 = "3883219334702a12fdac23cc1f0904201f6903dbd6fba9099ee560fe2b569b18",
        ),
        XmlSelectionBoundaryVector(
            id = "SB030",
            kind = XmlSelectionBoundaryKind.PRUNE,
            variant = "DUPLICATE",
            numbers = listOf(2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDMwIiwibGFiZWwiOiJBbGxvdyBkdXBsaWNhdGUgcHJ1bmluZyBhdCB0aGUgZXhhY3QgdHdvLXNsb3QgYnVkZ2V0Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJQUlVORSIsInZhcmlhbnQiOiJEVVBMSUNBVEUiLCJudW1iZXJzIjpbMl0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBQ0NFUFQiLCJjb2RlIjoiTk9ORSJ9LCJjb250cmFjdCI6IkFuIGV4aXN0aW5nIHBydW5lZCByb290IGRvZXMgbm90IGNvbnN1bWUgYSBuZXcgYXRvbSBzbG90OyBvcmlnaW5hbCBzZWxlY3Rpb24gcmVtYWlucyBpbW11dGFibGUuIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDo2MiIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "c54491336f844d7afead9fa6310284feea0417436aa99e02c330a34e7fff78a5",
        ),
        XmlSelectionBoundaryVector(
            id = "SB031",
            kind = XmlSelectionBoundaryKind.PATH,
            variant = "ROOT",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDMxIiwibGFiZWwiOiJBY2NlcHQgdGhlIGV4YWN0IHJvb3QgcGF0aCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiUEFUSCIsInZhcmlhbnQiOiJST09UIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBQ0NFUFQiLCJjb2RlIjoiTk9ORSJ9LCJjb250cmFjdCI6IkEgcm9vdCB0YXJnZXQgaXMgYm91bmQgdG8gdGhlIGVtcHR5IGVsZW1lbnQgcGF0aC4iLCJzb3VyY2VHYXAiOiJYbWxOb2RlU2VsZWN0aW9uLmt0OjkxLTk4IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "47d266b33061c733c6a56ad9ebb7d38f1613b05946fee1653ef3123594a3e2c1",
        ),
        XmlSelectionBoundaryVector(
            id = "SB032",
            kind = XmlSelectionBoundaryKind.PATH,
            variant = "WRONG_LENGTH",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_03_LOCATION_MISMATCH,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDMyIiwibGFiZWwiOiJSZWplY3QgYSBjaGlsZCB0YXJnZXQgYWdhaW5zdCBhIHJvb3QtbGVuZ3RoIHBhdGgiLCJvcGVyYXRpb24iOnsia2luZCI6IlBBVEgiLCJ2YXJpYW50IjoiV1JPTkdfTEVOR1RIIiwibnVtYmVycyI6W10sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiTE9DQVRJT05fTUlTTUFUQ0gifSwiY29udHJhY3QiOiJMb2NhdGlvbiBjaGVja3MgY29tcGFyZSBwYXRoIGxlbmd0aCBiZWZvcmUgb3JkaW5hbCB2YWx1ZXMuIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDo5NiIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "3817fe3fd3a1794dbffb19ef952b65276193248f38b48a5dd50f98ec469a8d56",
        ),
        XmlSelectionBoundaryVector(
            id = "SB033",
            kind = XmlSelectionBoundaryKind.PATH,
            variant = "WRONG_ORDINAL",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_03_LOCATION_MISMATCH,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDMzIiwibGFiZWwiOiJSZWplY3QgYSBzYW1lLWxlbmd0aCBzaWJsaW5nIG9yZGluYWwgbWlzbWF0Y2giLCJvcGVyYXRpb24iOnsia2luZCI6IlBBVEgiLCJ2YXJpYW50IjoiV1JPTkdfT1JESU5BTCIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6IkxPQ0FUSU9OX01JU01BVENIIn0sImNvbnRyYWN0IjoiRXF1YWwgcGF0aCBsZW5ndGhzIGRvIG5vdCBwZXJtaXQgc2libGluZyBzdWJzdGl0dXRpb24uIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDo5OCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "624e0617b28416768c70f4c26079fae286066122392d17a09c53dbcb19f1d719",
        ),
        XmlSelectionBoundaryVector(
            id = "SB034",
            kind = XmlSelectionBoundaryKind.PATH,
            variant = "NULL_TARGET",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_03_LOCATION_MISMATCH,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM0IiwibGFiZWwiOiJSZWplY3QgcGF0aCBiaW5kaW5nIHdoZW4gZXhhY3QgYXRvbXMgaGF2ZSBubyB0YXJnZXQgaWRlbnRpdHkiLCJvcGVyYXRpb24iOnsia2luZCI6IlBBVEgiLCJ2YXJpYW50IjoiTlVMTF9UQVJHRVQiLCJudW1iZXJzIjpbXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJMT0NBVElPTl9NSVNNQVRDSCJ9LCJjb250cmFjdCI6IkEgdGFyZ2V0bGVzcyBleGFjdC1hdG9tIHNlbGVjdGlvbiBjYW5ub3QgY2xhaW0gYSBzZWxlY3RlZCBhcGV4IGxvY2F0aW9uLiIsInNvdXJjZUdhcCI6IlhtbE5vZGVTZWxlY3Rpb24ua3Q6OTMiLCJjb250cm9scyI6W119",
            bindingSha256 = "19f1c391ee2918b77e80e9535e50df8f6ed020df7c7bcbe96c14c206aae1d33a",
        ),
        XmlSelectionBoundaryVector(
            id = "SB035",
            kind = XmlSelectionBoundaryKind.PATH,
            variant = "DEFAULT_PARENT",
            numbers = emptyList(),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM1IiwibGFiZWwiOiJBY2NlcHQgZXhhY3QgbG9jYXRpb24gd2l0aG91dCBhbiBvcHRpb25hbCBwYXJlbnQgY29uc3RyYWludCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiUEFUSCIsInZhcmlhbnQiOiJERUZBVUxUX1BBUkVOVCIsIm51bWJlcnMiOltdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJBbiBvbWl0dGVkIHBhcmVudCBjb25zdHJhaW50IGRvZXMgbm90IGludmFsaWRhdGUgYSBjb3JyZWN0IHRhcmdldCBpZGVudGl0eS4iLCJzb3VyY2VHYXAiOiJYbWxOb2RlU2VsZWN0aW9uLmt0OjgwLTgzIiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "43cd70708acc85134ec7baed1e3b8737e5a44ee03561dacde20f0f94360c41b6",
        ),
        XmlSelectionBoundaryVector(
            id = "SB036",
            kind = XmlSelectionBoundaryKind.TEXT,
            variant = "MEASURE",
            numbers = listOf(20),
            utf16CodeUnits = listOf(56_320),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "MALFORMED_REFERENCE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDM2IiwibGFiZWwiOiJSZWplY3QgYSBsb25lIGxvdyBzdXJyb2dhdGUiLCJvcGVyYXRpb24iOnsia2luZCI6IlRFWFQiLCJ2YXJpYW50IjoiTUVBU1VSRSIsIm51bWJlcnMiOlsyMF0sInV0ZjE2Q29kZVVuaXRzIjpbNTYzMjBdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sImNvbnRyYWN0IjoiTWFsZm9ybWVkIFVURi0xNiBpcyByZWplY3RlZCByYXRoZXIgdGhhbiByZXBsYWNlZC4iLCJzb3VyY2VHYXAiOiJYbWxSZWZlcmVuY2VMaW1pdHMua3Q6NDYtNDciLCJjb250cm9scyI6WyJSMDY0IHRlcm1pbmFsIGhpZ2gtc3Vycm9nYXRlIGNhc2UgcmV1c2VkIl19",
            bindingSha256 = "26a6a976c1a3899313805ba9e2d77a5e269fa62795b6c227665b06ba9e12e7bc",
        ),
    )
