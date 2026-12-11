package kotlinxmlsigner.verification

private const val BOUNDARY_PART_01_SELECTION_COUNTS: String = "SELECTION_COUNTS"

/** Fixed synthetic vectors for the version 3 selection-boundary contract. */
internal val xmlSelectionBoundaryVectorsPart01: List<XmlSelectionBoundaryVector> =
    listOf(
        XmlSelectionBoundaryVector(
            id = "SB001",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxUriUtf8Bytes",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxUriUtf8Bytes must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDAxIiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4VXJpVXRmOEJ5dGVzIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJDT05GSUciLCJ2YXJpYW50IjoibWF4VXJpVXRmOEJ5dGVzIiwibnVtYmVycyI6Wy0xXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFSR1VNRU5UIiwiY29kZSI6Im1heFVyaVV0ZjhCeXRlcyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "db3ac504eb4660a68d1d28f8c18c5da5f5121bbbab63979e8bb1fd98dd7003c7",
        ),
        XmlSelectionBoundaryVector(
            id = "SB002",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxIdValueUtf8Bytes",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxIdValueUtf8Bytes must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDAyIiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4SWRWYWx1ZVV0ZjhCeXRlcyIsIm9wZXJhdGlvbiI6eyJraW5kIjoiQ09ORklHIiwidmFyaWFudCI6Im1heElkVmFsdWVVdGY4Qnl0ZXMiLCJudW1iZXJzIjpbLTFdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQVJHVU1FTlQiLCJjb2RlIjoibWF4SWRWYWx1ZVV0ZjhCeXRlcyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "bdf5b262d836d0b4e9af2829238abbcbc9bcaee9dab905a8138fe39ae51ff733",
        ),
        XmlSelectionBoundaryVector(
            id = "SB003",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxIdClaims",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxIdClaims must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDAzIiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4SWRDbGFpbXMiLCJvcGVyYXRpb24iOnsia2luZCI6IkNPTkZJRyIsInZhcmlhbnQiOiJtYXhJZENsYWltcyIsIm51bWJlcnMiOlstMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBUkdVTUVOVCIsImNvZGUiOiJtYXhJZENsYWltcyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "1375900790d97d88cbf36711aa9c4b49edea37620d2ba3c35834d63ce1472618",
        ),
        XmlSelectionBoundaryVector(
            id = "SB004",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxSelectionAtoms",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxSelectionAtoms must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA0IiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4U2VsZWN0aW9uQXRvbXMiLCJvcGVyYXRpb24iOnsia2luZCI6IkNPTkZJRyIsInZhcmlhbnQiOiJtYXhTZWxlY3Rpb25BdG9tcyIsIm51bWJlcnMiOlstMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBUkdVTUVOVCIsImNvZGUiOiJtYXhTZWxlY3Rpb25BdG9tcyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "0f2120ddcd6e8f3e902715331de1702e8dcf873caf5b2663cfe672d0605f7d6d",
        ),
        XmlSelectionBoundaryVector(
            id = "SB005",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxSelectionVisits",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxSelectionVisits must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA1IiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4U2VsZWN0aW9uVmlzaXRzIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJDT05GSUciLCJ2YXJpYW50IjoibWF4U2VsZWN0aW9uVmlzaXRzIiwibnVtYmVycyI6Wy0xXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFSR1VNRU5UIiwiY29kZSI6Im1heFNlbGVjdGlvblZpc2l0cyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "ba3b129ab109173d94f46bcd19b4502c3cb2a72aa39ac0c6dc08f58fb9126dda",
        ),
        XmlSelectionBoundaryVector(
            id = "SB006",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxNamespaceVisits",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxNamespaceVisits must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA2IiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4TmFtZXNwYWNlVmlzaXRzIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJDT05GSUciLCJ2YXJpYW50IjoibWF4TmFtZXNwYWNlVmlzaXRzIiwibnVtYmVycyI6Wy0xXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFSR1VNRU5UIiwiY29kZSI6Im1heE5hbWVzcGFjZVZpc2l0cyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "169e41395d4619b08582317d14dccd972e582eb101ef8c9cfece6bf29ce69a8a",
        ),
        XmlSelectionBoundaryVector(
            id = "SB007",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "maxRegistryEntries",
            numbers = listOf(-1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "maxRegistryEntries must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA3IiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbWF4UmVnaXN0cnlFbnRyaWVzIiwib3BlcmF0aW9uIjp7ImtpbmQiOiJDT05GSUciLCJ2YXJpYW50IjoibWF4UmVnaXN0cnlFbnRyaWVzIiwibnVtYmVycyI6Wy0xXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFSR1VNRU5UIiwiY29kZSI6Im1heFJlZ2lzdHJ5RW50cmllcyBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJFYWNoIHJlZmVyZW5jZSBidWRnZXQgcmVqZWN0cyBhbiBpbnZhbGlkIG5lZ2F0aXZlIGNvbmZpZ3VyYXRpb24gYmVmb3JlIGFueSBvcGVyYXRpb24uIiwic291cmNlR2FwIjoiWG1sUmVmZXJlbmNlTGltaXRzLmt0OjE0LTIwIiwiY29udHJvbHMiOlsiU0IwMDgiLCJFeGlzdGluZyBwb3NpdGl2ZSBkZWZhdWx0cyBpbiBSNzAvTTU5Il19",
            bindingSha256 = "bad76daa39979181122e1a6283c24e2ef9dfb4650b6ed832e115812852d3f1f9",
        ),
        XmlSelectionBoundaryVector(
            id = "SB008",
            kind = XmlSelectionBoundaryKind.CONFIG,
            variant = "ALL_ZERO",
            numbers = listOf(0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA4IiwibGFiZWwiOiJBY2NlcHQgYWxsIHNldmVuIHplcm8gYnVkZ2V0cyBhcyBhIGNvbmZpZ3VyYXRpb24iLCJvcGVyYXRpb24iOnsia2luZCI6IkNPTkZJRyIsInZhcmlhbnQiOiJBTExfWkVSTyIsIm51bWJlcnMiOlswXSwidXRmMTZDb2RlVW5pdHMiOltdfSwiZXhwZWN0ZWQiOnsia2luZCI6IkFDQ0VQVCIsImNvZGUiOiJOT05FIn0sImNvbnRyYWN0IjoiWmVybyBpcyBhIHN1cHBvcnRlZCBmYWlsLWNsb3NlZCBidWRnZXQsIG5vdCBhbiBpbnZhbGlkIG5lZ2F0aXZlIHZhbHVlLiIsInNvdXJjZUdhcCI6IlhtbFJlZmVyZW5jZUxpbWl0cy5rdDoxNC0yMCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "ca365e5f82b40151e642f3496d550b61c507055b582b6a97983e7297c2a9d9e3",
        ),
        XmlSelectionBoundaryVector(
            id = "SB009",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_01_SELECTION_COUNTS,
            numbers = listOf(2, -1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "Selection work must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDA5IiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgc2VsZWN0aW9uIGJhdGNoIGNvdW50Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJXT1JLIiwidmFyaWFudCI6IlNFTEVDVElPTl9DT1VOVFMiLCJudW1iZXJzIjpbMiwtMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBUkdVTUVOVCIsImNvZGUiOiJTZWxlY3Rpb24gd29yayBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJBbiBpbnZhbGlkIGJhdGNoIGNvdW50IGNhbm5vdCByZXBsZW5pc2ggYSB3b3JrIGJ1ZGdldC4iLCJzb3VyY2VHYXAiOiJYbWxTZWxlY3Rpb25Xb3JrLmt0OjU5IiwiY29udHJvbHMiOlsiU0IwMTEiLCJTQjAxMiJdfQ==",
            bindingSha256 = "8b20802aa0ecd9d27ff6980ab398946641d95199e76cf06f4d6bf361373724c5",
        ),
        XmlSelectionBoundaryVector(
            id = "SB010",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = "NAMESPACE_COUNTS",
            numbers = listOf(2, -1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ARGUMENT,
            expectedCode = "Namespace work must be non-negative.",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDEwIiwibGFiZWwiOiJSZWplY3QgbmVnYXRpdmUgbmFtZXNwYWNlIGJhdGNoIGNvdW50Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJXT1JLIiwidmFyaWFudCI6Ik5BTUVTUEFDRV9DT1VOVFMiLCJudW1iZXJzIjpbMiwtMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJBUkdVTUVOVCIsImNvZGUiOiJOYW1lc3BhY2Ugd29yayBtdXN0IGJlIG5vbi1uZWdhdGl2ZS4ifSwiY29udHJhY3QiOiJBbiBpbnZhbGlkIGJhdGNoIGNvdW50IGNhbm5vdCByZXBsZW5pc2ggYSBuYW1lc3BhY2UgYnVkZ2V0LiIsInNvdXJjZUdhcCI6IlhtbFNlbGVjdGlvbldvcmsua3Q6NDYiLCJjb250cm9scyI6WyJTQjAxNCIsIlNCMDE1Il19",
            bindingSha256 = "6255a38333c7623e5a4d5d63602dd48c554674721cde760b0ac7530693ecb451",
        ),
        XmlSelectionBoundaryVector(
            id = "SB011",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_01_SELECTION_COUNTS,
            numbers = listOf(2, 1, 1, 1),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.REFERENCE,
            expectedCode = "SELECTION_LIMIT",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDExIiwibGFiZWwiOiJSZWplY3QgdGhlIGZpcnN0IHZpc2l0IGJleW9uZCBhbiBleGFjdCBzZWxlY3Rpb24gYnVkZ2V0Iiwib3BlcmF0aW9uIjp7ImtpbmQiOiJXT1JLIiwidmFyaWFudCI6IlNFTEVDVElPTl9DT1VOVFMiLCJudW1iZXJzIjpbMiwxLDEsMV0sInV0ZjE2Q29kZVVuaXRzIjpbXX0sImV4cGVjdGVkIjp7ImtpbmQiOiJSRUZFUkVOQ0UiLCJjb2RlIjoiU0VMRUNUSU9OX0xJTUlUIn0sImNvbnRyYWN0IjoiVHdvIHJlYWwgY291bnRlZCB2aXNpdHMgZml0OyBhIHRoaXJkIGlzIHJlamVjdGVkIHJhdGhlciB0aGFuIHRydW5jYXRlZC4iLCJzb3VyY2VHYXAiOiJYbWxTZWxlY3Rpb25Xb3JrLmt0OjYwIiwiY29udHJvbHMiOltdfQ==",
            bindingSha256 = "d1954b30f95a77e97f0c0af7b44721d10fc28f79d5b5e0bdc0000342b17754f6",
        ),
        XmlSelectionBoundaryVector(
            id = "SB012",
            kind = XmlSelectionBoundaryKind.WORK,
            variant = BOUNDARY_PART_01_SELECTION_COUNTS,
            numbers = listOf(0, 0),
            utf16CodeUnits = emptyList(),
            expectedKind = XmlSelectionBoundaryExpectedKind.ACCEPT,
            expectedCode = "NONE",
            sourceJsonBase64 =
                "eyJpZCI6IlNCMDEyIiwibGFiZWwiOiJBbGxvdyB6ZXJvIHdvcmsgYXQgYSB6ZXJvIHNlbGVjdGlvbiBidWRnZXQiLCJvcGVyYXRpb24iOnsia2luZCI6IldPUksiLCJ2YXJpYW50IjoiU0VMRUNUSU9OX0NPVU5UUyIsIm51bWJlcnMiOlswLDBdLCJ1dGYxNkNvZGVVbml0cyI6W119LCJleHBlY3RlZCI6eyJraW5kIjoiQUNDRVBUIiwiY29kZSI6Ik5PTkUifSwiY29udHJhY3QiOiJaZXJvIGJhdGNoIHdvcmsgZG9lcyBub3QgY29uc3VtZSBidWRnZXQ7IHRoZSByZWFsIGNoZWNrcG9pbnQgc3RpbGwgZXhlY3V0ZXMuIiwic291cmNlR2FwIjoiWG1sU2VsZWN0aW9uV29yay5rdDo1OS02MCIsImNvbnRyb2xzIjpbXX0=",
            bindingSha256 = "7abd2e44ba4d7dc98fe5b5d32bdfd55190da0062b0171617222bf65de0f48eea",
        ),
    )
