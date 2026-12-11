package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M001_EXPECTED_BYTES: Int = 26
private const val XML_SELECTION_M002_EXPECTED_BYTES: Int = 34
private const val XML_SELECTION_M003_EXPECTED_BYTES: Int = 14
private const val XML_SELECTION_M004_EXPECTED_BYTES: Int = 21
private const val XML_SELECTION_M005_EXPECTED_BYTES: Int = 29
private const val XML_SELECTION_M006_EXPECTED_BYTES: Int = 54
private const val XML_SELECTION_M007_EXPECTED_BYTES: Int = 282
private const val XML_SELECTION_M008_EXPECTED_BYTES: Int = 264
private const val XML_SELECTION_M001_INPUT_SELECTION_MODE: String = "REFERENCE"
private const val XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M001_EXPECTED_OUTCOME: String = "BYTES"

internal val xmlSelectionVectorsPart01: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M001",
            label = "Empty URI cannot restore comments",
            input =
                XmlSelectionInput(
                    xml = "<?p?><r><!--c--><a/></r><?q?>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = "<?p?>\n<r><a></a></r>\n<?q?>",
                    hex = "3c3f703f3e0a3c723e3c613e3c2f613e3c2f723e0a3c3f713f3e",
                    bytes = XML_SELECTION_M001_EXPECTED_BYTES,
                    sha256 = "25bc9bbfb4d43aa09ae3d8df5404963a24fd56bb83a7573c6b5c499a38587f29",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDEiLCJsYWJlbCI6IkVtcHR5IFVSSSBjYW5ub3QgcmVzdG9yZSBjb21tZW50cyIsInhtbCI6Ijw/cD8+PHI+PCEtLWMtLT48YS8+PC9yPjw/cT8+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOnRydWUsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8P3A/PlxuPHI+PGE+PC9hPjwvcj5cbjw/cT8+IiwiaGV4IjoiM2MzZjcwM2YzZTBhM2M3MjNlM2M2MTNlM2MyZjYxM2UzYzJmNzIzZTBhM2MzZjcxM2YzZSIsImJ5dGVzIjoyNiwic2hhMjU2IjoiMjViYzliYmZiNGQ0M2FhMDlhZTNkOGRmNTQwNDk2M2EyNGZkNTZiYjgzYTc1NzNjNmI1YzQ5OWEzODU4N2YyOSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
        XmlSelectionVector(
            id = "M002",
            label = "Root XPointer preserves comment eligibility",
            input =
                XmlSelectionInput(
                    xml = "<?p?><r><!--c--><a/></r><?q?>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#xpointer(/)",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = "<?p?>\n<r><!--c--><a></a></r>\n<?q?>",
                    hex = "3c3f703f3e0a3c723e3c212d2d632d2d3e3c613e3c2f613e3c2f723e0a3c3f713f3e",
                    bytes = XML_SELECTION_M002_EXPECTED_BYTES,
                    sha256 = "9437255f1ea86bc247344b81b8b4f90c496b56fdf7044885c97012e1cd49b50c",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDIiLCJsYWJlbCI6IlJvb3QgWFBvaW50ZXIgcHJlc2VydmVzIGNvbW1lbnQgZWxpZ2liaWxpdHkiLCJ4bWwiOiI8P3A/PjxyPjwhLS1jLS0+PGEvPjwvcj48P3E/PiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoLykifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjp0cnVlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPD9wPz5cbjxyPjwhLS1jLS0+PGE+PC9hPjwvcj5cbjw/cT8+IiwiaGV4IjoiM2MzZjcwM2YzZTBhM2M3MjNlM2MyMTJkMmQ2MzJkMmQzZTNjNjEzZTNjMmY2MTNlM2MyZjcyM2UwYTNjM2Y3MTNmM2UiLCJieXRlcyI6MzQsInNoYTI1NiI6Ijk0MzcyNTVmMWVhODZiYzI0NzM0NGI4MWI4YjRmOTBjNDk2YjU2ZmRmNzA0NDg4NWM5NzAxMmUxY2Q0OWI1MGMifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M003",
            label = "Root element identity differs from document",
            input =
                XmlSelectionInput(
                    xml = "<?p?><r><a/></r><?q?>",
                    selection = XmlSelectionSpec(mode = "ROOT_SUBTREE", isCommentsEligible = true),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = "<r><a></a></r>",
                    hex = "3c723e3c613e3c2f613e3c2f723e",
                    bytes = XML_SELECTION_M003_EXPECTED_BYTES,
                    sha256 = "5b21927aeb9385d7f268b52b9053243dbbd1f512744fca4205d91f48a72b5d72",
                ),
            assertions =
                XmlSelectionAssertions(
                    identity = XmlSelectionIdentity(isDocumentDistinctFromRoot = true),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDMiLCJsYWJlbCI6IlJvb3QgZWxlbWVudCBpZGVudGl0eSBkaWZmZXJzIGZyb20gZG9jdW1lbnQiLCJ4bWwiOiI8P3A/PjxyPjxhLz48L3I+PD9xPz4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJPT1RfU1VCVFJFRSIsImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PGE+PC9hPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzYxM2UzYzJmNjEzZTNjMmY3MjNlIiwiYnl0ZXMiOjE0LCJzaGEyNTYiOiI1YjIxOTI3YWViOTM4NWQ3ZjI2OGI1MmI5MDUzMjQzZGJiZDFmNTEyNzQ0ZmNhNDIwNWQ5MWY0OGE3MmI1ZDcyIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsImlkZW50aXR5QXNzZXJ0aW9ucyI6eyJkb2N1bWVudERpc3RpbmN0RnJvbVJvb3QiOnRydWV9fQ==",
        ),
        XmlSelectionVector(
            id = "M004",
            label = "Shortname ID excludes comments",
            input =
                XmlSelectionInput(
                    xml = "<r><a Id=\"a\"><!--c--><b/></a></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#a",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = "<a Id=\"a\"><b></b></a>",
                    hex = "3c612049643d2261223e3c623e3c2f623e3c2f613e",
                    bytes = XML_SELECTION_M004_EXPECTED_BYTES,
                    sha256 = "6dddd8908545229aa26dd00a472c34e97d773f557746f0c31c6a5e8a41a15f63",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDQiLCJsYWJlbCI6IlNob3J0bmFtZSBJRCBleGNsdWRlcyBjb21tZW50cyIsInhtbCI6IjxyPjxhIElkPVwiYVwiPjwhLS1jLS0+PGIvPjwvYT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6dHJ1ZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxhIElkPVwiYVwiPjxiPjwvYj48L2E+IiwiaGV4IjoiM2M2MTIwNDk2NDNkMjI2MTIyM2UzYzYyM2UzYzJmNjIzZTNjMmY2MTNlIiwiYnl0ZXMiOjIxLCJzaGEyNTYiOiI2ZGRkZDg5MDg1NDUyMjlhYTI2ZGQwMGE0NzJjMzRlOTdkNzczZjU1Nzc0NmYwYzMxYzZhNWU4YTQxYTE1ZjYzIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M005",
            label = "ID XPointer includes comments",
            input =
                XmlSelectionInput(
                    xml = "<r><a Id=\"a\"><!--c--><b/></a></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#xpointer(id('a'))",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = "<a Id=\"a\"><!--c--><b></b></a>",
                    hex = "3c612049643d2261223e3c212d2d632d2d3e3c623e3c2f623e3c2f613e",
                    bytes = XML_SELECTION_M005_EXPECTED_BYTES,
                    sha256 = "b30830c01aa600c1bbd02c9650ce3d929e839464567009a7c7f9407ae22154a8",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDUiLCJsYWJlbCI6IklEIFhQb2ludGVyIGluY2x1ZGVzIGNvbW1lbnRzIiwieG1sIjoiPHI+PGEgSWQ9XCJhXCI+PCEtLWMtLT48Yi8+PC9hPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiI3hwb2ludGVyKGlkKCdhJykpIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6dHJ1ZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxhIElkPVwiYVwiPjwhLS1jLS0+PGI+PC9iPjwvYT4iLCJoZXgiOiIzYzYxMjA0OTY0M2QyMjYxMjIzZTNjMjEyZDJkNjMyZDJkM2UzYzYyM2UzYzJmNjIzZTNjMmY2MTNlIiwiYnl0ZXMiOjI5LCJzaGEyNTYiOiJiMzA4MzBjMDFhYTYwMGMxYmJkMDJjOTY1MGNlM2Q5MjllODM5NDY0NTY3MDA5YTdjN2Y5NDA3YWUyMjE1NGE4In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M006",
            label = "Selection retains Unicode and canonical attribute ordering",
            input =
                XmlSelectionInput(
                    xml = """<r><a Id="a" z="&quot;&amp;" a="é">𐀀&amp;&lt;&gt;</a></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#a",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 = """<a Id="a" a="é" z="&quot;&amp;">𐀀&amp;&lt;&gt;</a>""",
                    hex =
                        "3c612049643d22612220613d22c3a922207a3d222671756f743b26616d703b223ef090808026616d703b266c743b2667743b3c2f613e",
                    bytes = XML_SELECTION_M006_EXPECTED_BYTES,
                    sha256 = "c7871191e92b7b37d39830d633736c79bb1b27dff6520bb7f01e2474bced8909",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDYiLCJsYWJlbCI6IlNlbGVjdGlvbiByZXRhaW5zIFVuaWNvZGUgYW5kIGNhbm9uaWNhbCBhdHRyaWJ1dGUgb3JkZXJpbmciLCJ4bWwiOiI8cj48YSBJZD1cImFcIiB6PVwiJnF1b3Q7JmFtcDtcIiBhPVwiw6lcIj7wkICAJmFtcDsmbHQ7Jmd0OzwvYT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8YSBJZD1cImFcIiBhPVwiw6lcIiB6PVwiJnF1b3Q7JmFtcDtcIj7wkICAJmFtcDsmbHQ7Jmd0OzwvYT4iLCJoZXgiOiIzYzYxMjA0OTY0M2QyMjYxMjIyMDYxM2QyMmMzYTkyMjIwN2EzZDIyMjY3MTc1NmY3NDNiMjY2MTZkNzAzYjIyM2VmMDkwODA4MDI2NjE2ZDcwM2IyNjZjNzQzYjI2Njc3NDNiM2MyZjYxM2UiLCJieXRlcyI6NTQsInNoYTI1NiI6ImM3ODcxMTkxZTkyYjdiMzdkMzk4MzBkNjMzNzM2Yzc5YmIxYjI3ZGZmNjUyMGJiN2YwMWUyNDc0YmNlZDg5MDkifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M007",
            label = "Enveloped removes containing signature only",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s1"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><v>one</v></s:Signature><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s2"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><v>two</v></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s2"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></s:Transform></s:Transforms></s:Reference></s:SignedInfo><v>two</v></s:Signature></r>""",
                    hex =
                        "3c723e3c733a5369676e617475726520786d6c6e733a733d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723222049643d227332223e3c733a5369676e6564496e666f3e3c733a5265666572656e6365205552493d22223e3c733a5472616e73666f726d733e3c733a5472616e73666f726d20416c676f726974686d3d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723656e76656c6f7065642d7369676e6174757265223e3c2f733a5472616e73666f726d3e3c2f733a5472616e73666f726d733e3c2f733a5265666572656e63653e3c2f733a5369676e6564496e666f3e3c763e74776f3c2f763e3c2f733a5369676e61747572653e3c2f723e",
                    bytes = XML_SELECTION_M007_EXPECTED_BYTES,
                    sha256 = "1efd752a2b94c0443237b1cc1b9a9621cfd2f0b286bf9a932ce4e147e721700c",
                ),
            assertions =
                XmlSelectionAssertions(
                    membership =
                        XmlSelectionMembership(
                            retainedElementPaths = listOf(listOf(1)),
                            excludedElementPaths = listOf(listOf(0)),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDciLCJsYWJlbCI6IkVudmVsb3BlZCByZW1vdmVzIGNvbnRhaW5pbmcgc2lnbmF0dXJlIG9ubHkiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInMxXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48dj5vbmU8L3Y+PC9zOlNpZ25hdHVyZT48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInMyXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48dj50d288L3Y+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzMlwiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCI+PC9zOlRyYW5zZm9ybT48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjx2PnR3bzwvdj48L3M6U2lnbmF0dXJlPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzczM2E1MzY5Njc2ZTYxNzQ3NTcyNjUyMDc4NmQ2YzZlNzMzYTczM2QyMjY4NzQ3NDcwM2EyZjJmNzc3Nzc3MmU3NzMzMmU2ZjcyNjcyZjMyMzAzMDMwMmYzMDM5MmY3ODZkNmM2NDczNjk2NzIzMjIyMDQ5NjQzZDIyNzMzMjIyM2UzYzczM2E1MzY5Njc2ZTY1NjQ0OTZlNjY2ZjNlM2M3MzNhNTI2NTY2NjU3MjY1NmU2MzY1MjA1NTUyNDkzZDIyMjIzZTNjNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDczM2UzYzczM2E1NDcyNjE2ZTczNjY2ZjcyNmQyMDQxNmM2NzZmNzI2OTc0Njg2ZDNkMjI2ODc0NzQ3MDNhMmYyZjc3Nzc3NzJlNzczMzJlNmY3MjY3MmYzMjMwMzAzMDJmMzAzOTJmNzg2ZDZjNjQ3MzY5NjcyMzY1NmU3NjY1NmM2ZjcwNjU2NDJkNzM2OTY3NmU2MTc0NzU3MjY1MjIzZTNjMmY3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkM2UzYzJmNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDczM2UzYzJmNzMzYTUyNjU2NjY1NzI2NTZlNjM2NTNlM2MyZjczM2E1MzY5Njc2ZTY1NjQ0OTZlNjY2ZjNlM2M3NjNlNzQ3NzZmM2MyZjc2M2UzYzJmNzMzYTUzNjk2NzZlNjE3NDc1NzI2NTNlM2MyZjcyM2UiLCJieXRlcyI6MjgyLCJzaGEyNTYiOiIxZWZkNzUyYTJiOTRjMDQ0MzIzN2IxY2MxYjlhOTYyMWNmZDJmMGIyODZiZjlhOTMyY2U0ZTE0N2U3MjE3MDBjIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sIm1lbWJlcnNoaXBBc3NlcnRpb25zIjp7InJldGFpbmVkRWxlbWVudFBhdGhzIjpbWzFdXSwiZXhjbHVkZWRFbGVtZW50UGF0aHMiOltbMF1dfX0=",
        ),
        XmlSelectionVector(
            id = "M008",
            label = "Equal sibling signatures retain distinct identity",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M001_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M001_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M001_EXPECTED_OUTCOME,
                    utf8 =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></s:Transform></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    hex =
                        "3c723e3c733a5369676e617475726520786d6c6e733a733d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723223e3c733a5369676e6564496e666f3e3c733a5265666572656e6365205552493d22223e3c733a5472616e73666f726d733e3c733a5472616e73666f726d20416c676f726974686d3d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723656e76656c6f7065642d7369676e6174757265223e3c2f733a5472616e73666f726d3e3c2f733a5472616e73666f726d733e3c2f733a5265666572656e63653e3c2f733a5369676e6564496e666f3e3c2f733a5369676e61747572653e3c2f723e",
                    bytes = XML_SELECTION_M008_EXPECTED_BYTES,
                    sha256 = "7d3b85ff498788df1d153d53498113b6dee4892947a00b615bcef7ac1cb6a474",
                ),
            assertions =
                XmlSelectionAssertions(
                    identity =
                        XmlSelectionIdentity(distinctPairs = listOf(listOf(listOf(0), listOf(1)))),
                    membership =
                        XmlSelectionMembership(
                            retainedElementPaths = listOf(listOf(0)),
                            excludedElementPaths = listOf(listOf(1)),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDgiLCJsYWJlbCI6IkVxdWFsIHNpYmxpbmcgc2lnbmF0dXJlcyByZXRhaW4gZGlzdGluY3QgaWRlbnRpdHkiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiPjwvczpUcmFuc2Zvcm0+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzczM2E1MzY5Njc2ZTYxNzQ3NTcyNjUyMDc4NmQ2YzZlNzMzYTczM2QyMjY4NzQ3NDcwM2EyZjJmNzc3Nzc3MmU3NzMzMmU2ZjcyNjcyZjMyMzAzMDMwMmYzMDM5MmY3ODZkNmM2NDczNjk2NzIzMjIzZTNjNzMzYTUzNjk2NzZlNjU2NDQ5NmU2NjZmM2UzYzczM2E1MjY1NjY2NTcyNjU2ZTYzNjUyMDU1NTI0OTNkMjIyMjNlM2M3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkNzMzZTNjNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDIwNDE2YzY3NmY3MjY5NzQ2ODZkM2QyMjY4NzQ3NDcwM2EyZjJmNzc3Nzc3MmU3NzMzMmU2ZjcyNjcyZjMyMzAzMDMwMmYzMDM5MmY3ODZkNmM2NDczNjk2NzIzNjU2ZTc2NjU2YzZmNzA2NTY0MmQ3MzY5Njc2ZTYxNzQ3NTcyNjUyMjNlM2MyZjczM2E1NDcyNjE2ZTczNjY2ZjcyNmQzZTNjMmY3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkNzMzZTNjMmY3MzNhNTI2NTY2NjU3MjY1NmU2MzY1M2UzYzJmNzMzYTUzNjk2NzZlNjU2NDQ5NmU2NjZmM2UzYzJmNzMzYTUzNjk2NzZlNjE3NDc1NzI2NTNlM2MyZjcyM2UiLCJieXRlcyI6MjY0LCJzaGEyNTYiOiI3ZDNiODVmZjQ5ODc4OGRmMWQxNTNkNTM0OTgxMTNiNmRlZTQ4OTI5NDdhMDBiNjE1YmNlZjdhYzFjYjZhNDc0In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMSwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sImlkZW50aXR5QXNzZXJ0aW9ucyI6eyJkaXN0aW5jdFBhaXJzIjpbW1swXSxbMV1dXX0sIm1lbWJlcnNoaXBBc3NlcnRpb25zIjp7InJldGFpbmVkRWxlbWVudFBhdGhzIjpbWzBdXSwiZXhjbHVkZWRFbGVtZW50UGF0aHMiOltbMV1dfX0=",
        ),
    )
