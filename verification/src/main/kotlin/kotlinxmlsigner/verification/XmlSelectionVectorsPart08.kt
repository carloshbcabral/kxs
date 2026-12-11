package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M057_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M058_EXPECTED_BYTES: Int = 11
private const val XML_SELECTION_M059_EXPECTED_BYTES: Int = 22
private const val XML_SELECTION_M057_INPUT_SELECTION_MODE: String = "EXPLICIT_ATOMS"
private const val XML_SELECTION_M057_EXPECTED_OUTCOME: String = "BYTES"

internal val xmlSelectionVectorsPart08: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M057",
            label = "Exclusive visible utilization ignores an excluded prefixed attribute",
            input =
                XmlSelectionInput(
                    xml = """<r xmlns:p="urn:p" p:a="v"/>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M057_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(kind = "SUBTREE", elementPath = emptyList()),
                                ),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = emptyList(),
                                        namespaceUri = "urn:p",
                                        localName = "a",
                                    ),
                                ),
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
                    outcome = XML_SELECTION_M057_EXPECTED_OUTCOME,
                    utf8 = "<r></r>",
                    hex = "3c723e3c2f723e",
                    bytes = XML_SELECTION_M057_EXPECTED_BYTES,
                    sha256 = "20d13f6a6d17add4bb57119c483c110df7677045f874667a018ab2702e2f6247",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTciLCJsYWJlbCI6IkV4Y2x1c2l2ZSB2aXNpYmxlIHV0aWxpemF0aW9uIGlnbm9yZXMgYW4gZXhjbHVkZWQgcHJlZml4ZWQgYXR0cmlidXRlIiwieG1sIjoiPHIgeG1sbnM6cD1cInVybjpwXCIgcDphPVwidlwiLz4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6W119XSwiZXhjbHVkZSI6W3sia2luZCI6IkFUVFJJQlVURSIsImVsZW1lbnRQYXRoIjpbXSwibmFtZXNwYWNlVXJpIjoidXJuOnAiLCJsb2NhbE5hbWUiOiJhIn1dLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJFWENMVVNJVkVfMV8wIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxyPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzJmNzIzZSIsImJ5dGVzIjo3LCJzaGEyNTYiOiIyMGQxM2Y2YTZkMTdhZGQ0YmI1NzExOWM0ODNjMTEwZGY3Njc3MDQ1Zjg3NDY2N2EwMThhYjI3MDJlMmY2MjQ3In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M058",
            label = "Exclusive PrefixList cannot introduce a missing namespace atom",
            input =
                XmlSelectionInput(
                    xml = "<p:r xmlns:p=\"urn:p\"/>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M057_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(kind = "ELEMENT", elementPath = emptyList()),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = "EXCLUSIVE_1_0",
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = listOf("p"),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M057_EXPECTED_OUTCOME,
                    utf8 = "<p:r></p:r>",
                    hex = "3c703a723e3c2f703a723e",
                    bytes = XML_SELECTION_M058_EXPECTED_BYTES,
                    sha256 = "031da6c2dd96149f4950b74b7d5454ed1230674882fccf32869e86c7bb679fe6",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTgiLCJsYWJlbCI6IkV4Y2x1c2l2ZSBQcmVmaXhMaXN0IGNhbm5vdCBpbnRyb2R1Y2UgYSBtaXNzaW5nIG5hbWVzcGFjZSBhdG9tIiwieG1sIjoiPHA6ciB4bWxuczpwPVwidXJuOnBcIi8+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJFTEVNRU5UIiwiZWxlbWVudFBhdGgiOltdfV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJFWENMVVNJVkVfMV8wIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOlsicCJdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxwOnI+PC9wOnI+IiwiaGV4IjoiM2M3MDNhNzIzZTNjMmY3MDNhNzIzZSIsImJ5dGVzIjoxMSwic2hhMjU2IjoiMDMxZGE2YzJkZDk2MTQ5ZjQ5NTBiNzRiN2Q1NDU0ZWQxMjMwNjc0ODgyZmNjZjMyODY5ZTg2YzdiYjY3OWZlNiJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJub3RlIjoiQSByYXcgbm9kZS1zZXQgbWF5IHByb2R1Y2Ugbm9uLXdlbGwtZm9ybWVkIGJ5dGVzLiBQcmVmaXhMaXN0IHNlbGVjdHMgaGFuZGxpbmcgZm9yIGV4aXN0aW5nIG5hbWVzcGFjZSBtZW1iZXJzaGlwLCBub3QgbmV3IG1lbWJlcnNoaXAuIn0=",
        ),
        XmlSelectionVector(
            id = "M059",
            label = "C14N1.1 own excluded base participates when omitted ancestor triggers fixup",
            input =
                XmlSelectionInput(
                    xml = """<r xml:base="a/"><x xml:base="b"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M057_INPUT_SELECTION_MODE,
                            include =
                                listOf(XmlSelectionAtom(kind = "SUBTREE", elementPath = listOf(0))),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = listOf(0),
                                        namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                        localName = "base",
                                    ),
                                ),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = "INCLUSIVE_1_1",
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M057_EXPECTED_OUTCOME,
                    utf8 = "<x xml:base=\"a/b\"></x>",
                    hex = "3c7820786d6c3a626173653d22612f62223e3c2f783e",
                    bytes = XML_SELECTION_M059_EXPECTED_BYTES,
                    sha256 = "74f3b676f749557772cf7e9447d710297b04f80816d5ad3d7c38b7fe8a4fe976",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTkiLCJsYWJlbCI6IkMxNE4xLjEgb3duIGV4Y2x1ZGVkIGJhc2UgcGFydGljaXBhdGVzIHdoZW4gb21pdHRlZCBhbmNlc3RvciB0cmlnZ2VycyBmaXh1cCIsInhtbCI6IjxyIHhtbDpiYXNlPVwiYS9cIj48eCB4bWw6YmFzZT1cImJcIi8+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiRVhQTElDSVRfQVRPTVMiLCJpbmNsdWRlIjpbeyJraW5kIjoiU1VCVFJFRSIsImVsZW1lbnRQYXRoIjpbMF19XSwiZXhjbHVkZSI6W3sia2luZCI6IkFUVFJJQlVURSIsImVsZW1lbnRQYXRoIjpbMF0sIm5hbWVzcGFjZVVyaSI6Imh0dHA6Ly93d3cudzMub3JnL1hNTC8xOTk4L25hbWVzcGFjZSIsImxvY2FsTmFtZSI6ImJhc2UifV0sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHggeG1sOmJhc2U9XCJhL2JcIj48L3g+IiwiaGV4IjoiM2M3ODIwNzg2ZDZjM2E2MjYxNzM2NTNkMjI2MTJmNjIyMjNlM2MyZjc4M2UiLCJieXRlcyI6MjIsInNoYTI1NiI6Ijc0ZjNiNjc2Zjc0OTU1Nzc3MmNmN2U5NDQ3ZDcxMDI5N2IwNGY4MDgxNmQ1YWQzZDdjMzhiN2ZlOGE0ZmU5NzYifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwibm9ybWF0aXZlIjp7InVybCI6Imh0dHBzOi8vd3d3LnczLm9yZy9UUi94bWwtYzE0bjExLyNEb2NTdWJzZXRzIiwic2VjdGlvbiI6IjIuNCIsInJlYXNvbiI6IlRoZSB0cmlnZ2VyaW5nIG9taXR0ZWQgYW5jZXN0b3IgY2FycmllcyBiYXNlOyByZWR1Y3Rpb24gaW5jbHVkZXMgc291cmNlIGJhc2UgdmFsdWVzIG9uIEUxLi5FbisxIGJlZm9yZSBtZXJnaW5nIGRlcml2ZWQgb3V0cHV0LiIsImVycmF0YSI6Imh0dHBzOi8vd3d3LnczLm9yZy8yMDA4LzA1L3htbC1jMTRuMTEtZXJyYXRhIiwiZXJyYXRhUmV2aWV3IjoiRTExLTAxIGNvcnJlY3RzIHNlY3Rpb24zLjggZXhhbXBsZTsgRTExLTAyIGNsYXJpZmllcyBub2RlLXNldCBpbnB1dCBtb2RlbC4gTmVpdGhlciByZW1vdmVzIHRoZSBzZWN0aW9uMi40IHNvdXJjZS12YWx1ZSBydWxlLiJ9fQ==",
        ),
    )
