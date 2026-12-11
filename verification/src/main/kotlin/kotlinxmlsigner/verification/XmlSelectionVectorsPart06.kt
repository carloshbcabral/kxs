package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M041_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M042_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M043_EXPECTED_BYTES: Int = 67
private const val XML_SELECTION_M044_EXPECTED_BYTES: Int = 30
private const val XML_SELECTION_M045_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M046_EXPECTED_BYTES: Int = 27
private const val XML_SELECTION_M047_EXPECTED_BYTES: Int = 31
private const val XML_SELECTION_M048_EXPECTED_BYTES: Int = 16
private const val XML_SELECTION_M041_INPUT_SELECTION_MODE: String = "EXPLICIT_ATOMS"
private const val XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND: String = "SUBTREE"
private const val XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M041_EXPECTED_OUTCOME: String = "BYTES"
private const val XML_SELECTION_M041_EXPECTED_UTF8: String = "<x></x>"
private const val XML_SELECTION_M041_EXPECTED_HEX: String = "3c783e3c2f783e"
private const val XML_SELECTION_M041_EXPECTED_SHA256: String =
    "f61cb5a0aeeb5c226ee2b4ea2d9edc1941f7acfc869b8425942f1546fea65fad"

internal val xmlSelectionVectorsPart06: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M041",
            label = "Excluding own xml:id changes output membership but not source ID index",
            input =
                XmlSelectionInput(
                    xml = """<r xml:id="outer"><x xml:id="inner"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0),
                                    ),
                                ),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = listOf(0),
                                        namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                        localName = "id",
                                    ),
                                ),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = XML_SELECTION_M041_EXPECTED_UTF8,
                    hex = XML_SELECTION_M041_EXPECTED_HEX,
                    bytes = XML_SELECTION_M041_EXPECTED_BYTES,
                    sha256 = XML_SELECTION_M041_EXPECTED_SHA256,
                ),
            assertions =
                XmlSelectionAssertions(
                    identity =
                        XmlSelectionIdentity(
                            sourceIdStillResolves =
                                XmlSelectionIdIdentity(value = "inner", elementPath = listOf(0)),
                            hasNoSyntheticIdClaims = true,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDEiLCJsYWJlbCI6IkV4Y2x1ZGluZyBvd24geG1sOmlkIGNoYW5nZXMgb3V0cHV0IG1lbWJlcnNoaXAgYnV0IG5vdCBzb3VyY2UgSUQgaW5kZXgiLCJ4bWwiOiI8ciB4bWw6aWQ9XCJvdXRlclwiPjx4IHhtbDppZD1cImlubmVyXCIvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzBdfV0sImV4Y2x1ZGUiOlt7ImtpbmQiOiJBVFRSSUJVVEUiLCJlbGVtZW50UGF0aCI6WzBdLCJuYW1lc3BhY2VVcmkiOiJodHRwOi8vd3d3LnczLm9yZy9YTUwvMTk5OC9uYW1lc3BhY2UiLCJsb2NhbE5hbWUiOiJpZCJ9XSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8eD48L3g+IiwiaGV4IjoiM2M3ODNlM2MyZjc4M2UiLCJieXRlcyI6Nywic2hhMjU2IjoiZjYxY2I1YTBhZWViNWMyMjZlZTJiNGVhMmQ5ZWRjMTk0MWY3YWNmYzg2OWI4NDI1OTQyZjE1NDZmZWE2NWZhZCJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJpZGVudGl0eUFzc2VydGlvbnMiOnsic291cmNlSWRTdGlsbFJlc29sdmVzIjp7InZhbHVlIjoiaW5uZXIiLCJlbGVtZW50UGF0aCI6WzBdfSwibm9TeW50aGV0aWNJZENsYWltcyI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M042",
            label = "Other XML-namespace attributes do not inherit in C14N1.1",
            input =
                XmlSelectionInput(
                    xml = "<r xml:custom=\"v\"><x/></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = XML_SELECTION_M041_EXPECTED_UTF8,
                    hex = XML_SELECTION_M041_EXPECTED_HEX,
                    bytes = XML_SELECTION_M042_EXPECTED_BYTES,
                    sha256 = XML_SELECTION_M041_EXPECTED_SHA256,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDIiLCJsYWJlbCI6Ik90aGVyIFhNTC1uYW1lc3BhY2UgYXR0cmlidXRlcyBkbyBub3QgaW5oZXJpdCBpbiBDMTROMS4xIiwieG1sIjoiPHIgeG1sOmN1c3RvbT1cInZcIj48eC8+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiU1VCVFJFRSIsImVsZW1lbnRQYXRoIjpbMF19XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHg+PC94PiIsImhleCI6IjNjNzgzZTNjMmY3ODNlIiwiYnl0ZXMiOjcsInNoYTI1NiI6ImY2MWNiNWEwYWVlYjVjMjI2ZWUyYjRlYTJkOWVkYzE5NDFmN2FjZmM4NjliODQyNTk0MmYxNTQ2ZmVhNjVmYWQifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M043",
            label = "C14N1.1 base fixup stops at the nearest included ancestor",
            input =
                XmlSelectionInput(
                    xml =
                        """<r xml:base="https://example.invalid/a/"><o xml:base="b/"><x xml:base="c"/></o></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ELEMENT_SHELL",
                                        elementPath = emptyList(),
                                        attributes = "ALL",
                                        namespaces = "ALL",
                                    ),
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 =
                        """<r xml:base="https://example.invalid/a/"><x xml:base="b/c"></x></r>""",
                    hex =
                        "3c7220786d6c3a626173653d2268747470733a2f2f6578616d706c652e696e76616c69642f612f223e3c7820786d6c3a626173653d22622f63223e3c2f783e3c2f723e",
                    bytes = XML_SELECTION_M043_EXPECTED_BYTES,
                    sha256 = "387c5d11db717e9ea3f2acad3bbdba7da5a94355ffe8e3765070629e2a6ae971",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDMiLCJsYWJlbCI6IkMxNE4xLjEgYmFzZSBmaXh1cCBzdG9wcyBhdCB0aGUgbmVhcmVzdCBpbmNsdWRlZCBhbmNlc3RvciIsInhtbCI6IjxyIHhtbDpiYXNlPVwiaHR0cHM6Ly9leGFtcGxlLmludmFsaWQvYS9cIj48byB4bWw6YmFzZT1cImIvXCI+PHggeG1sOmJhc2U9XCJjXCIvPjwvbz48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJFTEVNRU5UX1NIRUxMIiwiZWxlbWVudFBhdGgiOltdLCJhdHRyaWJ1dGVzIjoiQUxMIiwibmFtZXNwYWNlcyI6IkFMTCJ9LHsia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzAsMF19XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHIgeG1sOmJhc2U9XCJodHRwczovL2V4YW1wbGUuaW52YWxpZC9hL1wiPjx4IHhtbDpiYXNlPVwiYi9jXCI+PC94Pjwvcj4iLCJoZXgiOiIzYzcyMjA3ODZkNmMzYTYyNjE3MzY1M2QyMjY4NzQ3NDcwNzMzYTJmMmY2NTc4NjE2ZDcwNmM2NTJlNjk2ZTc2NjE2YzY5NjQyZjYxMmYyMjNlM2M3ODIwNzg2ZDZjM2E2MjYxNzM2NTNkMjI2MjJmNjMyMjNlM2MyZjc4M2UzYzJmNzIzZSIsImJ5dGVzIjo2Nywic2hhMjU2IjoiMzg3YzVkMTFkYjcxN2U5ZWEzZjJhY2FkM2JiZGJhN2RhNWE5NDM1NWZmZThlMzc2NTA3MDYyOWUyYTZhZTk3MSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
        XmlSelectionVector(
            id = "M044",
            label = "Excluding xml:base from an included parent does not trigger fixup",
            input =
                XmlSelectionInput(
                    xml = """<r xml:base="a/"><x xml:base="../b"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = emptyList(),
                                    ),
                                ),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = emptyList(),
                                        namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                        localName = "base",
                                    ),
                                ),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = "<r><x xml:base=\"../b\"></x></r>",
                    hex = "3c723e3c7820786d6c3a626173653d222e2e2f62223e3c2f783e3c2f723e",
                    bytes = XML_SELECTION_M044_EXPECTED_BYTES,
                    sha256 = "5212a1da65a7b80035394486455be522f483fb7ef5924b1e3732e8faa2a3e60a",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDQiLCJsYWJlbCI6IkV4Y2x1ZGluZyB4bWw6YmFzZSBmcm9tIGFuIGluY2x1ZGVkIHBhcmVudCBkb2VzIG5vdCB0cmlnZ2VyIGZpeHVwIiwieG1sIjoiPHIgeG1sOmJhc2U9XCJhL1wiPjx4IHhtbDpiYXNlPVwiLi4vYlwiLz48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJTVUJUUkVFIiwiZWxlbWVudFBhdGgiOltdfV0sImV4Y2x1ZGUiOlt7ImtpbmQiOiJBVFRSSUJVVEUiLCJlbGVtZW50UGF0aCI6W10sIm5hbWVzcGFjZVVyaSI6Imh0dHA6Ly93d3cudzMub3JnL1hNTC8xOTk4L25hbWVzcGFjZSIsImxvY2FsTmFtZSI6ImJhc2UifV0sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PHggeG1sOmJhc2U9XCIuLi9iXCI+PC94Pjwvcj4iLCJoZXgiOiIzYzcyM2UzYzc4MjA3ODZkNmMzYTYyNjE3MzY1M2QyMjJlMmUyZjYyMjIzZTNjMmY3ODNlM2MyZjcyM2UiLCJieXRlcyI6MzAsInNoYTI1NiI6IjUyMTJhMWRhNjVhN2I4MDAzNTM5NDQ4NjQ1NWJlNTIyZjQ4M2ZiN2VmNTkyNGIxZTM3MzJlOGZhYTJhM2U2MGEifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M045",
            label = "Omitted-element base fixup with empty result omits the attribute",
            input =
                XmlSelectionInput(
                    xml = """<r xml:base="a/"><x xml:base="../"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = XML_SELECTION_M041_EXPECTED_UTF8,
                    hex = XML_SELECTION_M041_EXPECTED_HEX,
                    bytes = XML_SELECTION_M045_EXPECTED_BYTES,
                    sha256 = XML_SELECTION_M041_EXPECTED_SHA256,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDUiLCJsYWJlbCI6Ik9taXR0ZWQtZWxlbWVudCBiYXNlIGZpeHVwIHdpdGggZW1wdHkgcmVzdWx0IG9taXRzIHRoZSBhdHRyaWJ1dGUiLCJ4bWwiOiI8ciB4bWw6YmFzZT1cImEvXCI+PHggeG1sOmJhc2U9XCIuLi9cIi8+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiU1VCVFJFRSIsImVsZW1lbnRQYXRoIjpbMF19XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHg+PC94PiIsImhleCI6IjNjNzgzZTNjMmY3ODNlIiwiYnl0ZXMiOjcsInNoYTI1NiI6ImY2MWNiNWEwYWVlYjVjMjI2ZWUyYjRlYTJkOWVkYzE5NDFmN2FjZmM4NjliODQyNTk0MmYxNTQ2ZmVhNjVmYWQifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M046",
            label = "Exclusive subset imports no ancestor XML attributes",
            input =
                XmlSelectionInput(
                    xml = """<r xmlns:p="urn:p" xml:lang="en"><o><p:x/></o></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = "EXCLUSIVE_1_0",
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = "<p:x xmlns:p=\"urn:p\"></p:x>",
                    hex = "3c703a7820786d6c6e733a703d2275726e3a70223e3c2f703a783e",
                    bytes = XML_SELECTION_M046_EXPECTED_BYTES,
                    sha256 = "85969719f9eef349b57d5b67410fa08f57df276fad48b0d18b68e7d03bcbd2c5",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDYiLCJsYWJlbCI6IkV4Y2x1c2l2ZSBzdWJzZXQgaW1wb3J0cyBubyBhbmNlc3RvciBYTUwgYXR0cmlidXRlcyIsInhtbCI6IjxyIHhtbG5zOnA9XCJ1cm46cFwiIHhtbDpsYW5nPVwiZW5cIj48bz48cDp4Lz48L28+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiU1VCVFJFRSIsImVsZW1lbnRQYXRoIjpbMCwwXX1dLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiRVhDTFVTSVZFXzFfMCIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8cDp4IHhtbG5zOnA9XCJ1cm46cFwiPjwvcDp4PiIsImhleCI6IjNjNzAzYTc4MjA3ODZkNmM2ZTczM2E3MDNkMjI3NTcyNmUzYTcwMjIzZTNjMmY3MDNhNzgzZSIsImJ5dGVzIjoyNywic2hhMjU2IjoiODU5Njk3MTlmOWVlZjM0OWI1N2Q1YjY3NDEwZmEwOGY1N2RmMjc2ZmFkNDhiMGQxOGI2OGU3ZDAzYmNiZDJjNSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
        XmlSelectionVector(
            id = "M047",
            label = "Exclusive PrefixList retains QName context only when explicitly included",
            input =
                XmlSelectionInput(
                    xml = """<r xmlns:q="urn:q"><o><x a="q:t"/></o></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M041_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = "EXCLUSIVE_1_0",
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = listOf("q", "missing", "#default"),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = """<x xmlns:q="urn:q" a="q:t"></x>""",
                    hex = "3c7820786d6c6e733a713d2275726e3a712220613d22713a74223e3c2f783e",
                    bytes = XML_SELECTION_M047_EXPECTED_BYTES,
                    sha256 = "74e0b90b0e90e4e06f95a00a215f428df6fefe1ccfdd970b170f465b769ff6e9",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDciLCJsYWJlbCI6IkV4Y2x1c2l2ZSBQcmVmaXhMaXN0IHJldGFpbnMgUU5hbWUgY29udGV4dCBvbmx5IHdoZW4gZXhwbGljaXRseSBpbmNsdWRlZCIsInhtbCI6IjxyIHhtbG5zOnE9XCJ1cm46cVwiPjxvPjx4IGE9XCJxOnRcIi8+PC9vPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzAsMF19XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IkVYQ0xVU0lWRV8xXzAiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6WyJxIiwibWlzc2luZyIsIiNkZWZhdWx0Il19LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHggeG1sbnM6cT1cInVybjpxXCIgYT1cInE6dFwiPjwveD4iLCJoZXgiOiIzYzc4MjA3ODZkNmM2ZTczM2E3MTNkMjI3NTcyNmUzYTcxMjIyMDYxM2QyMjcxM2E3NDIyM2UzYzJmNzgzZSIsImJ5dGVzIjozMSwic2hhMjU2IjoiNzRlMGI5MGIwZTkwZTRlMDZmOTVhMDBhMjE1ZjQyOGRmNmZlZmUxY2NmZGQ5NzBiMTcwZjQ2NWI3NjlmZjZlOSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
        XmlSelectionVector(
            id = "M048",
            label = "Inherited namespace atoms on siblings have distinct owners",
            input =
                XmlSelectionInput(
                    xml = "<r xmlns:p=\"urn:p\"><a/><b/></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M041_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "NAMESPACE",
                                        elementPath = listOf(0),
                                        prefix = "p",
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M041_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M041_EXPECTED_OUTCOME,
                    utf8 = " xmlns:p=\"urn:p\"",
                    hex = "20786d6c6e733a703d2275726e3a7022",
                    bytes = XML_SELECTION_M048_EXPECTED_BYTES,
                    sha256 = "4b8edd5b4d771634a7d873d9fcd61debd7dee5f185b0cbec58a1c4d1890729b2",
                ),
            assertions =
                XmlSelectionAssertions(
                    identity =
                        XmlSelectionIdentity(
                            distinctNamespacePairs =
                                listOf(
                                    XmlSelectionNamespaceIdentity(
                                        firstOwner = listOf(0),
                                        secondOwner = listOf(1),
                                        prefix = "p",
                                        sameUri = "urn:p",
                                    ),
                                ),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDgiLCJsYWJlbCI6IkluaGVyaXRlZCBuYW1lc3BhY2UgYXRvbXMgb24gc2libGluZ3MgaGF2ZSBkaXN0aW5jdCBvd25lcnMiLCJ4bWwiOiI8ciB4bWxuczpwPVwidXJuOnBcIj48YS8+PGIvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6Ik5BTUVTUEFDRSIsImVsZW1lbnRQYXRoIjpbMF0sInByZWZpeCI6InAifV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IiB4bWxuczpwPVwidXJuOnBcIiIsImhleCI6IjIwNzg2ZDZjNmU3MzNhNzAzZDIyNzU3MjZlM2E3MDIyIiwiYnl0ZXMiOjE2LCJzaGEyNTYiOiI0YjhlZGQ1YjRkNzcxNjM0YTdkODczZDlmY2Q2MWRlYmQ3ZGVlNWYxODViMGNiZWM1OGExYzRkMTg5MDcyOWIyIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsImlkZW50aXR5QXNzZXJ0aW9ucyI6eyJkaXN0aW5jdE5hbWVzcGFjZVBhaXJzIjpbeyJmaXJzdE93bmVyIjpbMF0sInNlY29uZE93bmVyIjpbMV0sInByZWZpeCI6InAiLCJzYW1lVXJpIjoidXJuOnAifV19fQ==",
        ),
    )
