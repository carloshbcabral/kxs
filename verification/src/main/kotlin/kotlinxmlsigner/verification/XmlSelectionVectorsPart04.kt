package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M027_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M028_EXPECTED_BYTES: Int = 19
private const val XML_SELECTION_M029_EXPECTED_BYTES: Int = 9
private const val XML_SELECTION_M030_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M031_EXPECTED_BYTES: Int = 12
private const val XML_SELECTION_M032_EXPECTED_BYTES: Int = 14
private const val XML_SELECTION_M025_INPUT_SELECTION_MODE: String = "REFERENCE"
private const val XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M025_EXPECTED_OUTCOME: String = "BYTES"
private const val XML_SELECTION_M027_INPUT_SELECTION_MODE: String = "EXPLICIT_ATOMS"

internal val xmlSelectionVectorsPart04: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M025",
            label = "Real transform removes an otherwise resolved expected element",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><x Id="x">v</x></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M025_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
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
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "",
                    hex = "",
                    bytes = 0,
                    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
            assertions =
                XmlSelectionAssertions(
                    coverageRequirement =
                        XmlSelectionCoverageRequirement(
                            kind = "EXACT_SOURCE_ELEMENT",
                            elementPath = listOf(0, 1),
                        ),
                    expectedCoverage =
                        XmlSelectionCoverageExpected(
                            outcome = "MISSING_REQUIRED_MEMBERSHIP",
                            isElementPresent = false,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjUiLCJsYWJlbCI6IlJlYWwgdHJhbnNmb3JtIHJlbW92ZXMgYW4gb3RoZXJ3aXNlIHJlc29sdmVkIGV4cGVjdGVkIGVsZW1lbnQiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjx4IElkPVwieFwiPnY8L3g+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiN4In0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiIiLCJoZXgiOiIiLCJieXRlcyI6MCwic2hhMjU2IjoiZTNiMGM0NDI5OGZjMWMxNDlhZmJmNGM4OTk2ZmI5MjQyN2FlNDFlNDY0OWI5MzRjYTQ5NTk5MWI3ODUyYjg1NSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzAsMCwwLDAsMF0sImRlcml2ZU5lYXJlc3RTaWduYXR1cmUiOnRydWV9LCJjb3ZlcmFnZVJlcXVpcmVtZW50Ijp7ImtpbmQiOiJFWEFDVF9TT1VSQ0VfRUxFTUVOVCIsImVsZW1lbnRQYXRoIjpbMCwxXX0sImV4cGVjdGVkQ292ZXJhZ2UiOnsib3V0Y29tZSI6Ik1JU1NJTkdfUkVRVUlSRURfTUVNQkVSU0hJUCIsImVsZW1lbnRQcmVzZW50IjpmYWxzZX0sIm9yaWdpbmFsUmVxdWlyZW1lbnQiOiJTMjciLCJub3RlIjoiUGVuZGluZyByZWFsIHRyYW5zZm9ybSBleGVjdXRpb247IG5vdCBhIHNpZ25hdHVyZS12ZXJpZmljYXRpb24gcmVzdWx0LiJ9",
        ),
        XmlSelectionVector(
            id = "M026",
            label = "Same-name sibling cannot replace expected identity",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><a Id="left"/><a Id="right"/><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M025_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#right",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                            transformElementPath = listOf(2, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = "REJECT",
                    reason = "LOCATION_MISMATCH",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            assertions =
                XmlSelectionAssertions(
                    expectedLocation =
                        XmlSelectionLocation(
                            expectedElementPath = listOf(0),
                            requiredParentPath = emptyList(),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjYiLCJsYWJlbCI6IlNhbWUtbmFtZSBzaWJsaW5nIGNhbm5vdCByZXBsYWNlIGV4cGVjdGVkIGlkZW50aXR5IiwieG1sIjoiPHI+PGEgSWQ9XCJsZWZ0XCIvPjxhIElkPVwicmlnaHRcIi8+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiI3JpZ2h0In0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJMT0NBVElPTl9NSVNNQVRDSCIsIm5vUGFydGlhbE91dHB1dCI6dHJ1ZSwic2FmZURpYWdub3N0aWNzIjp0cnVlfSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlsyLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwiZXhwZWN0ZWRMb2NhdGlvbiI6eyJleHBlY3RlZEVsZW1lbnRQYXRoIjpbMF0sInJlcXVpcmVkUGFyZW50UGF0aCI6W119fQ==",
        ),
        XmlSelectionVector(
            id = "M027",
            label = "Present element cannot cover a removed required attribute",
            input =
                XmlSelectionInput(
                    xml = "<r><x a=\"v\"/></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M027_INPUT_SELECTION_MODE,
                            include =
                                listOf(XmlSelectionAtom(kind = "SUBTREE", elementPath = listOf(0))),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = listOf(0),
                                        namespaceUri = "",
                                        localName = "a",
                                    ),
                                ),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "<x></x>",
                    hex = "3c783e3c2f783e",
                    bytes = XML_SELECTION_M027_EXPECTED_BYTES,
                    sha256 = "f61cb5a0aeeb5c226ee2b4ea2d9edc1941f7acfc869b8425942f1546fea65fad",
                ),
            assertions =
                XmlSelectionAssertions(
                    coverageRequirement =
                        XmlSelectionCoverageRequirement(
                            kind = "EXACT_SOURCE_ATTRIBUTE",
                            elementPath = listOf(0),
                            namespaceUri = "",
                            localName = "a",
                        ),
                    expectedCoverage =
                        XmlSelectionCoverageExpected(
                            outcome = "MISSING_REQUIRED_MEMBERSHIP",
                            isElementPresent = true,
                            isAttributePresent = false,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjciLCJsYWJlbCI6IlByZXNlbnQgZWxlbWVudCBjYW5ub3QgY292ZXIgYSByZW1vdmVkIHJlcXVpcmVkIGF0dHJpYnV0ZSIsInhtbCI6IjxyPjx4IGE9XCJ2XCIvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzBdfV0sImV4Y2x1ZGUiOlt7ImtpbmQiOiJBVFRSSUJVVEUiLCJlbGVtZW50UGF0aCI6WzBdLCJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJhIn1dLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6Ijx4PjwveD4iLCJoZXgiOiIzYzc4M2UzYzJmNzgzZSIsImJ5dGVzIjo3LCJzaGEyNTYiOiJmNjFjYjVhMGFlZWI1YzIyNmVlMmI0ZWEyZDllZGMxOTQxZjdhY2ZjODY5Yjg0MjU5NDJmMTU0NmZlYTY1ZmFkIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsImNvdmVyYWdlUmVxdWlyZW1lbnQiOnsia2luZCI6IkVYQUNUX1NPVVJDRV9BVFRSSUJVVEUiLCJlbGVtZW50UGF0aCI6WzBdLCJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJhIn0sImV4cGVjdGVkQ292ZXJhZ2UiOnsib3V0Y29tZSI6Ik1JU1NJTkdfUkVRVUlSRURfTUVNQkVSU0hJUCIsImVsZW1lbnRQcmVzZW50Ijp0cnVlLCJhdHRyaWJ1dGVQcmVzZW50IjpmYWxzZX19",
        ),
        XmlSelectionVector(
            id = "M028",
            label = "Adjacent parser text events coalesce before identity assignment",
            input =
                XmlSelectionInput(
                    xml = "<r>a<![CDATA[<b]]>&amp;c</r>",
                    selection = XmlSelectionSpec(mode = "ROOT_SUBTREE", isCommentsEligible = true),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "<r>a&lt;b&amp;c</r>",
                    hex = "3c723e61266c743b6226616d703b633c2f723e",
                    bytes = XML_SELECTION_M028_EXPECTED_BYTES,
                    sha256 = "f5839c47ab7efd7caaaa2a617480875cdc6a49864194e50dc621f1c57c9b7583",
                ),
            assertions =
                XmlSelectionAssertions(
                    identity =
                        XmlSelectionIdentity(textNodesAtRoot = 1, textValues = listOf("a<b&c")),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjgiLCJsYWJlbCI6IkFkamFjZW50IHBhcnNlciB0ZXh0IGV2ZW50cyBjb2FsZXNjZSBiZWZvcmUgaWRlbnRpdHkgYXNzaWdubWVudCIsInhtbCI6IjxyPmE8IVtDREFUQVs8Yl1dPiZhbXA7Yzwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJPT1RfU1VCVFJFRSIsImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+YSZsdDtiJmFtcDtjPC9yPiIsImhleCI6IjNjNzIzZTYxMjY2Yzc0M2I2MjI2NjE2ZDcwM2I2MzNjMmY3MjNlIiwiYnl0ZXMiOjE5LCJzaGEyNTYiOiJmNTgzOWM0N2FiN2VmZDdjYWFhYTJhNjE3NDgwODc1Y2RjNmE0OTg2NDE5NGU1MGRjNjIxZjFjNTdjOWI3NTgzIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsImlkZW50aXR5QXNzZXJ0aW9ucyI6eyJ0ZXh0Tm9kZXNBdFJvb3QiOjEsInRleHRWYWx1ZXMiOlsiYTxiJmMiXX19",
        ),
        XmlSelectionVector(
            id = "M029",
            label = "Removing a comment does not merge existing source text identities",
            input =
                XmlSelectionInput(
                    xml = "<r>a<!--c-->b</r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M025_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "<r>ab</r>",
                    hex = "3c723e61623c2f723e",
                    bytes = XML_SELECTION_M029_EXPECTED_BYTES,
                    sha256 = "e0caef49a65a42530876f7395028e1ce0790ee397d14943b1e2fe5418c37680a",
                ),
            assertions =
                XmlSelectionAssertions(
                    identity =
                        XmlSelectionIdentity(
                            textNodesAtRoot = 2,
                            textValues = listOf("a", "b"),
                            hasDistinctTextKeys = true,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjkiLCJsYWJlbCI6IlJlbW92aW5nIGEgY29tbWVudCBkb2VzIG5vdCBtZXJnZSBleGlzdGluZyBzb3VyY2UgdGV4dCBpZGVudGl0aWVzIiwieG1sIjoiPHI+YTwhLS1jLS0+Yjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8cj5hYjwvcj4iLCJoZXgiOiIzYzcyM2U2MTYyM2MyZjcyM2UiLCJieXRlcyI6OSwic2hhMjU2IjoiZTBjYWVmNDlhNjVhNDI1MzA4NzZmNzM5NTAyOGUxY2UwNzkwZWUzOTdkMTQ5NDNiMWUyZmU1NDE4YzM3NjgwYSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJpZGVudGl0eUFzc2VydGlvbnMiOnsidGV4dE5vZGVzQXRSb290IjoyLCJ0ZXh0VmFsdWVzIjpbImEiLCJiIl0sImRpc3RpbmN0VGV4dEtleXMiOnRydWV9fQ==",
        ),
        XmlSelectionVector(
            id = "M030",
            label = "Element membership alone includes no attributes or children",
            input =
                XmlSelectionInput(
                    xml = "<r a=\"v\"><x/>t</r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M027_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(kind = "ELEMENT", elementPath = emptyList()),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "<r></r>",
                    hex = "3c723e3c2f723e",
                    bytes = XML_SELECTION_M030_EXPECTED_BYTES,
                    sha256 = "20d13f6a6d17add4bb57119c483c110df7677045f874667a018ab2702e2f6247",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzAiLCJsYWJlbCI6IkVsZW1lbnQgbWVtYmVyc2hpcCBhbG9uZSBpbmNsdWRlcyBubyBhdHRyaWJ1dGVzIG9yIGNoaWxkcmVuIiwieG1sIjoiPHIgYT1cInZcIj48eC8+dDwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IkVMRU1FTlQiLCJlbGVtZW50UGF0aCI6W119XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PC9yPiIsImhleCI6IjNjNzIzZTNjMmY3MjNlIiwiYnl0ZXMiOjcsInNoYTI1NiI6IjIwZDEzZjZhNmQxN2FkZDRiYjU3MTE5YzQ4M2MxMTBkZjc2NzcwNDVmODc0NjY3YTAxOGFiMjcwMmUyZjYyNDcifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M031",
            label = "An attribute atom can serialize without its element",
            input =
                XmlSelectionInput(
                    xml = "<r a=\"x&amp;y\"/>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M027_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = emptyList(),
                                        namespaceUri = "",
                                        localName = "a",
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = " a=\"x&amp;y\"",
                    hex = "20613d227826616d703b7922",
                    bytes = XML_SELECTION_M031_EXPECTED_BYTES,
                    sha256 = "46ba6bf084e6f2ef4e3dd035a64fc02d7e7346facdc52c199c19c0f429d9791f",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzEiLCJsYWJlbCI6IkFuIGF0dHJpYnV0ZSBhdG9tIGNhbiBzZXJpYWxpemUgd2l0aG91dCBpdHMgZWxlbWVudCIsInhtbCI6IjxyIGE9XCJ4JmFtcDt5XCIvPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiQVRUUklCVVRFIiwiZWxlbWVudFBhdGgiOltdLCJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJhIn1dLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiIgYT1cIngmYW1wO3lcIiIsImhleCI6IjIwNjEzZDIyNzgyNjYxNmQ3MDNiNzkyMiIsImJ5dGVzIjoxMiwic2hhMjU2IjoiNDZiYTZiZjA4NGU2ZjJlZjRlM2RkMDM1YTY0ZmMwMmQ3ZTczNDZmYWNkYzUyYzE5OWMxOWMwZjQyOWQ5NzkxZiJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJub3RlIjoiQ2Fub25pY2FsIG5vZGUtc2V0IG91dHB1dCBuZWVkIG5vdCBiZSB3ZWxsLWZvcm1lZCBYTUwuIn0=",
        ),
        XmlSelectionVector(
            id = "M032",
            label = "An omitted parent is traversed to selected text",
            input =
                XmlSelectionInput(
                    xml = "<r><o>left&amp;right</o></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M027_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "TEXT",
                                        elementPath = listOf(0),
                                        normalizedChildIndex = 0,
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M025_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M025_EXPECTED_OUTCOME,
                    utf8 = "left&amp;right",
                    hex = "6c65667426616d703b7269676874",
                    bytes = XML_SELECTION_M032_EXPECTED_BYTES,
                    sha256 = "8eb9ca898044746d130a7ce86070710ca3d1637a80ff66b43027a584e8498ac9",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzIiLCJsYWJlbCI6IkFuIG9taXR0ZWQgcGFyZW50IGlzIHRyYXZlcnNlZCB0byBzZWxlY3RlZCB0ZXh0IiwieG1sIjoiPHI+PG8+bGVmdCZhbXA7cmlnaHQ8L28+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiVEVYVCIsImVsZW1lbnRQYXRoIjpbMF0sIm5vcm1hbGl6ZWRDaGlsZEluZGV4IjowfV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6ImxlZnQmYW1wO3JpZ2h0IiwiaGV4IjoiNmM2NTY2NzQyNjYxNmQ3MDNiNzI2OTY3Njg3NCIsImJ5dGVzIjoxNCwic2hhMjU2IjoiOGViOWNhODk4MDQ0NzQ2ZDEzMGE3Y2U4NjA3MDcxMGNhM2QxNjM3YTgwZmY2NmI0MzAyN2E1ODRlODQ5OGFjOSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
    )
