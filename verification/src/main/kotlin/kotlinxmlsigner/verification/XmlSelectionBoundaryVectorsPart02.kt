package kotlinxmlsigner.verification

private const val BOUNDARY_PART_02_NAMESPACE_COUNTS: String = "NAMESPACE_COUNTS"
private const val BOUNDARY_PART_02_SELECTION_LIMIT: String = "SELECTION_LIMIT"

/** Fixed synthetic vectors for the version 3 selection-boundary contract. */
internal val xmlSelectionBoundaryVectorsPart02: List<XmlSelectionBoundaryVector> =
    listOf(
        XmlSelectionBoundaryVector(
            id = "SB013",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = "SELECTION_COUNTS",
            numbers = listOf(2_147_483_647, 2_147_483_647, 1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDEzIiwibGFiZWwiOiJSZWplY3Qgc2VsZWN0aW9uIGNvdW50ZXIgb3ZlcmZsb3cgd2l0aG91dCBsYXJnZSBsb29wcyIsIm9wZXJhdGlvbiI6eyJraW5kIjoiV09SSyIsInZhcmlhbnQiOiJTRUxFQ1RJT05fQ09VTlRTIiwibnVtYmVycyI6WzIxNDc0ODM2NDcsMjE0NzQ4MzY0NywxXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJTRUxFQ1RJT05fTElNSVQifSwiY29udHJhY3QiOiJUaGUgYmF0Y2ggQVBJIGhhbmRsZXMgSW50Lk1BWF9WQUxVRSBleGFjdGx5IGFuZCByZWplY3RzIG9uZSBtb3JlIHVuaXQgd2l0aG91dCBpbnRlZ2VyIHdyYXBhcm91bmQuIiwic291cmNlR2FwIjoiWG1sU2VsZWN0aW9uV29yay5rdDo2MCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "2387f292cf51709d3f9f36925d52bb13215385e55eb720443e23ea0ef93f7a3c",
        ),
        XmlSelectionBoundaryVector(
            id = "SB014",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_02_NAMESPACE_COUNTS,
            numbers = listOf(2, 1, 1, 1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE0IiwibGFiZWwiOiJSZWplY3QgdGhlIGZpcnN0IHZpc2l0IGJleW9uZCBhbiBleGFjdCBuYW1lc3BhY2UgYnVkZ2V0Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJXT1JLIiwidmFyaWFudCI6Ik5BTUVTUEFDRV9DT1VOVFMiLCJudW1iZXJzIjpbMiwxLDEsMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiU0VMRUNUSU9OX0xJTUlUIn0sImNvbnRyYWN0IjoiVHdvIGNvdW50ZWQgbmFtZXNwYWNlIHZpc2l0cyBmaXQ7IGEgdGhpcmQgaXMgcmVqZWN0ZWQuIiwic291cmNlR2FwIjoiWG1sU2VsZWN0aW9uV29yay5rdDo0NyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "e392bc6bd838429faf0ba3a4567aacbb59e3a747eb3a2fec9f9d80a834c46cc9",
        ),
        XmlSelectionBoundaryVector(
            id = "SB015",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_02_NAMESPACE_COUNTS,
            numbers = listOf(0, 0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE1IiwibGFiZWwiOiJBbGxvdyB6ZXJvIHdvcmsgYXQgYSB6ZXJvIG5hbWVzcGFjZSBidWRnZXQiLCJvcGVyYXRpb24iOnsia2luZCI6IldPUksiLCJ2YXJpYW50IjoiTkFNRVNQQUNFX0NPVU5UUyIsIm51bWJlcnMiOlswLDBdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJaZXJvIGJhdGNoIHdvcmsgc3RpbGwgcmVhY2hlcyBpdHMgY2hlY2twb2ludCB3aXRob3V0IGNvbnN1bWluZyBidWRnZXQuIiwic291cmNlR2FwIjoiWG1sU2VsZWN0aW9uV29yay5rdDo0Ni00NyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "dface4e6474a50cbe4e233580d022e163ff17d8116e4217f945bc1a06f0101a2",
        ),
        XmlSelectionBoundaryVector(
            id = "SB016",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_02_NAMESPACE_COUNTS,
            numbers = listOf(2_147_483_647, 2_147_483_647, 1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE2IiwibGFiZWwiOiJSZWplY3QgbmFtZXNwYWNlIGNvdW50ZXIgb3ZlcmZsb3cgd2l0aG91dCBsYXJnZSBsb29wcyIsIm9wZXJhdGlvbiI6eyJraW5kIjoiV09SSyIsInZhcmlhbnQiOiJOQU1FU1BBQ0VfQ09VTlRTIiwibnVtYmVycyI6WzIxNDc0ODM2NDcsMjE0NzQ4MzY0NywxXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJTRUxFQ1RJT05fTElNSVQifSwiY29udHJhY3QiOiJOYW1lc3BhY2UgYmF0Y2ggYWNjb3VudGluZyBkb2VzIG5vdCB3cmFwIGF0IEludC5NQVhfVkFMVUUuIiwic291cmNlR2FwIjoiWG1sU2VsZWN0aW9uV29yay5rdDo0NyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "09f6aa6336425e8d2a12bc9ab9ef68a72b73f859c81d0aa09a9a8bfd632a8fa5",
        ),
        XmlSelectionBoundaryVector(
            id = "SB017",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = "MEMBERSHIP",
            numbers = listOf(1, 2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE3IiwibGFiZWwiOiJSZWplY3QgYSBzZWNvbmQgY29tcGxldGVkIG1lbWJlcnNoaXAgY2hlY2sgYXQgYnVkZ2V0IG9uZSIsIm9wZXJhdGlvbiI6eyJraW5kIjoiV09SSyIsInZhcmlhbnQiOiJNRU1CRVJTSElQIiwibnVtYmVycyI6WzEsMl0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiU0VMRUNUSU9OX0xJTUlUIn0sImNvbnRyYWN0IjoiVGhlIGV4cGxpY2l0IGNvbXBsZXRlZC1tZW1iZXJzaGlwIGJ1ZGdldCBpcyBlbmZvcmNlZCBhdCBpdHMgZmlyc3Qgb3ZlcnJ1bi4iLCJzb3VyY2VHYXAiOiJYbWxTZWxlY3Rpb25Xb3JrLmt0OjIzIiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "26c497ccbc758a8b8d9ab6b1c690d32afc123083e8a17151f13ff8a988fb1817",
        ),
        XmlSelectionBoundaryVector(
            id = "SB018",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = "DECODED",
            numbers = listOf(1, 2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE4IiwibGFiZWwiOiJSZWplY3QgYSBzZWNvbmQgZGVjb2RlZCB0cmlwbGV0IGF0IGJ1ZGdldCBvbmUiLCJvcGVyYXRpb24iOnsia2luZCI6IldPUksiLCJ2YXJpYW50IjoiREVDT0RFRCIsIm51bWJlcnMiOlsxLDJdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiUkVGRVJFTkNFIiwiY29kZSI6IlNFTEVDVElPTl9MSU1JVCJ9LCJjb250cmFjdCI6IkRlY29kZWQgdHJpcGxldHMgY2Fubm90IGV4Y2VlZCB0aGUgb3BlcmF0aW9uIHdvcmsgYnVkZ2V0LiIsInNvdXJjZUdhcCI6IlhtbFNlbGVjdGlvbldvcmsua3Q6MzciLCJjb250cm9scyI6W119",
            bindingSha256 = "1da8b9ae2f3a4f1e7b5f5c86e2066fd04b03ba07f5d8426ffb5c0d6eedaa69c3",
        ),
        XmlSelectionBoundaryVector(
            id = "SB019",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = "CLAIMS",
            numbers = listOf(1, 2),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "ID_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDE5IiwibGFiZWwiOiJSZWplY3QgYSBzZWNvbmQgYWNjZXB0ZWQgSUQgY2xhaW0gYXQgYnVkZ2V0IG9uZSIsIm9wZXJhdGlvbiI6eyJraW5kIjoiV09SSyIsInZhcmlhbnQiOiJDTEFJTVMiLCJudW1iZXJzIjpbMSwyXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJJRF9MSU1JVCJ9LCJjb250cmFjdCI6IklEIGNsYWltIGFjY291bnRpbmcgaXMgYm91bmRlZCBpbmRlcGVuZGVudGx5IGZyb20gb3JkaW5hcnkgdmlzaXRzLiIsInNvdXJjZUdhcCI6IlhtbFNlbGVjdGlvbldvcmsua3Q6MzEiLCJjb250cm9scyI6WyJSMDYwIiwiTSByZWZlcmVuY2UgY2xhaW0tbGltaXQgY2FzZXMiXX0=",
            bindingSha256 = "62aa4afa8156ef2cb85cff9521afa7e2d5ccab77133d9feb6ca7c5f17973db8b",
        ),
        XmlSelectionBoundaryVector(
            id = "SB020",
            kind = XmlSelectionBoundaryKind.NAMESPACE,
            variant = "CONTEXT",
            numbers = listOf(9),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDIwIiwibGFiZWwiOiJBbGxvdyBleGFjdCBuaW5lLXZpc2l0IGluaGVyaXRlZCBuYW1lc3BhY2UgY29udGV4dCIsIm9wZXJhdGlvbiI6eyJraW5kIjoiTkFNRVNQQUNFIiwidmFyaWFudCI6IkNPTlRFWFQiLCJudW1iZXJzIjpbOV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBQ0NFUFQiLCJjb2RlIjoiTk9ORSJ9LCJjb250cmFjdCI6IkZvciB0aGUgZml4ZWQgdHdvLWVsZW1lbnQgbmFtZXNwYWNlIGZpeHR1cmUsIG5pbmUgcmVhbCBuYW1lc3BhY2UgdmlzaXRzIHByb2R1Y2UgeG1sL2RlZmF1bHQvcC9xIGJpbmRpbmdzLiIsInNvdXJjZUdhcCI6IlhtbFNuYXBzaG90Lmt0OjEwODsgWG1sU2VsZWN0aW9uV29yay5rdDo0NyIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "4fbbe3772683ee0cdfd37fbf26dbfcf19ae48a5ef15cb89d86964d2b9d620494",
        ),
        XmlSelectionBoundaryVector(
            id = "SB021",
            kind = XmlSelectionBoundaryKind.NAMESPACE,
            variant = "CONTEXT",
            numbers = listOf(8),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDIxIiwibGFiZWwiOiJSZWplY3QgaW5oZXJpdGVkIG5hbWVzcGFjZSB0cmF2ZXJzYWwgYXQgYnVkZ2V0IGVpZ2h0Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJOQU1FU1BBQ0UiLCJ2YXJpYW50IjoiQ09OVEVYVCIsIm51bWJlcnMiOls4XSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IlJFRkVSRU5DRSIsImNvZGUiOiJTRUxFQ1RJT05fTElNSVQifSwiY29udHJhY3QiOiJBIHJlYWwgYW5jZXN0b3IvZGVjbGFyYXRpb24gdHJhdmVyc2FsIGNhbm5vdCBieXBhc3MgdGhlIG5hbWVzcGFjZSBidWRnZXQ7IG5vIGNvbnRleHQgcmVzdWx0IGlzIHB1Ymxpc2hlZC4iLCJzb3VyY2VHYXAiOiJYbWxTbmFwc2hvdC5rdDoxMDg7IFhtbFNlbGVjdGlvbldvcmsua3Q6NDciLCJjb250cm9scyI6WyJTQjAyMCJdfQ==",
            bindingSha256 = "a1076723e57942967018d1f8cf049122ae6f2af56f265baa2d74a96064681778",
        ),
        XmlSelectionBoundaryVector(
            id = "SB022",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "EMPTY",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDIyIiwibGFiZWwiOiJCdWlsZCBhbiBlbXB0eSBzZWxlY3Rpb24gd2l0aCBhIHplcm8gYXRvbSBidWRnZXQiLCJvcGVyYXRpb24iOnsia2luZCI6IkFUT01TIiwidmFyaWFudCI6IkVNUFRZIiwibnVtYmVycyI6WzBdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJBbiBlbXB0eSBzZWxlY3Rpb24gaXMgcmVwcmVzZW50YWJsZSBhbmQgY29udGFpbnMgbm8gcm9vdCBhdG9tLiIsInNvdXJjZUdhcCI6IlhtbE5vZGVTZWxlY3Rpb24ua3Q6MTg3LTE4OCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "99ba89548c763152d9af8a6d855b5a9672f48243dc3cb6dc0a71b2dbd2278551",
        ),
        XmlSelectionBoundaryVector(
            id = "SB023",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "INCLUDE",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = BOUNDARY_PART_02_SELECTION_LIMIT,
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDIzIiwibGFiZWwiOiJSZWplY3QgZmlyc3QgZXhwbGljaXQgYXRvbSBhdCBhIHplcm8gYXRvbSBidWRnZXQiLCJvcGVyYXRpb24iOnsia2luZCI6IkFUT01TIiwidmFyaWFudCI6IklOQ0xVREUiLCJudW1iZXJzIjpbMF0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiU0VMRUNUSU9OX0xJTUlUIn0sImNvbnRyYWN0IjoiQSBmYWlsZWQgYnVpbGRlciBvcGVyYXRpb24gcHVibGlzaGVzIG5vIHNlbGVjdGlvbiByZXN1bHQ7IG5vIGJ1aWxkZXIgcm9sbGJhY2sgZ3VhcmFudGVlIGlzIGFzc3VtZWQuIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDoxODctMTg4IiwiY29udHJvbHMiOlsiU0IwMjIiLCJTQjAyNCJdfQ==",
            bindingSha256 = "81bc0097bca1f014226ecab4d1ceb77a78ef8f6bb8f3e623b15bf95f67101d60",
        ),
        XmlSelectionBoundaryVector(
            id = "SB024",
            kind = XmlSelectionBoundaryKind.ATOMS,
            variant = "DUPLICATE",
            numbers = listOf(1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDI0IiwibGFiZWwiOiJEbyBub3QgY2hhcmdlIGFuIGlkZW50aWNhbCBpbmNsdWRlZCBhdG9tIHR3aWNlIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJBVE9NUyIsInZhcmlhbnQiOiJEVVBMSUNBVEUiLCJudW1iZXJzIjpbMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBQ0NFUFQiLCJjb2RlIjoiTk9ORSJ9LCJjb250cmFjdCI6IkEgc2V0IGluc2VydGlvbiBkdXBsaWNhdGUgZml0cyBidWRnZXQgb25lIGFuZCB5aWVsZHMgdGhlIGV4cGVjdGVkIG1lbWJlcnNoaXAuIiwic291cmNlR2FwIjoiWG1sTm9kZVNlbGVjdGlvbi5rdDoxODctMTg4IiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "9eb491f5297053273c503a9fee7dc391670e5970101c23b1110c1726ac45b4ef",
        ),
    )
