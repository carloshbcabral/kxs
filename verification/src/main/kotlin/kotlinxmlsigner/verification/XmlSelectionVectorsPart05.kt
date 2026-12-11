package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M033_EXPECTED_BYTES: Int = 27
private const val XML_SELECTION_M034_EXPECTED_BYTES: Int = 42
private const val XML_SELECTION_M035_EXPECTED_BYTES: Int = 15
private const val XML_SELECTION_M036_EXPECTED_BYTES: Int = 16
private const val XML_SELECTION_M037_EXPECTED_BYTES: Int = 37
private const val XML_SELECTION_M038_EXPECTED_BYTES: Int = 49
private const val XML_SELECTION_M039_EXPECTED_BYTES: Int = 42
private const val XML_SELECTION_M040_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M033_INPUT_SELECTION_MODE: String = "EXPLICIT_ATOMS"
private const val XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND: String = "SUBTREE"
private const val XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M033_EXPECTED_OUTCOME: String = "BYTES"

internal val xmlSelectionVectorsPart05: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M033",
            label = "Inherited namespace axis survives omitted ancestors",
            input =
                XmlSelectionInput(
                    xml = "<r xmlns:p=\"urn:p\"><o><p:x/></o></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = "<p:x xmlns:p=\"urn:p\"></p:x>",
                    hex = "3c703a7820786d6c6e733a703d2275726e3a70223e3c2f703a783e",
                    bytes = XML_SELECTION_M033_EXPECTED_BYTES,
                    sha256 = "85969719f9eef349b57d5b67410fa08f57df276fad48b0d18b68e7d03bcbd2c5",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzMiLCJsYWJlbCI6IkluaGVyaXRlZCBuYW1lc3BhY2UgYXhpcyBzdXJ2aXZlcyBvbWl0dGVkIGFuY2VzdG9ycyIsInhtbCI6IjxyIHhtbG5zOnA9XCJ1cm46cFwiPjxvPjxwOngvPjwvbz48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJTVUJUUkVFIiwiZWxlbWVudFBhdGgiOlswLDBdfV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxwOnggeG1sbnM6cD1cInVybjpwXCI+PC9wOng+IiwiaGV4IjoiM2M3MDNhNzgyMDc4NmQ2YzZlNzMzYTcwM2QyMjc1NzI2ZTNhNzAyMjNlM2MyZjcwM2E3ODNlIiwiYnl0ZXMiOjI3LCJzaGEyNTYiOiI4NTk2OTcxOWY5ZWVmMzQ5YjU3ZDViNjc0MTBmYTA4ZjU3ZGYyNzZmYWQ0OGIwZDE4YjY4ZTdkMDNiY2JkMmM1In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M034",
            label = "Disjoint selected apexes have independent output context",
            input =
                XmlSelectionInput(
                    xml = """<r><a xmlns="urn:a"/><b xmlns="urn:b"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0),
                                    ),
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(1),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = """<a xmlns="urn:a"></a><b xmlns="urn:b"></b>""",
                    hex =
                        "3c6120786d6c6e733d2275726e3a61223e3c2f613e3c6220786d6c6e733d2275726e3a62223e3c2f623e",
                    bytes = XML_SELECTION_M034_EXPECTED_BYTES,
                    sha256 = "43b7d3836b3ea76123b8840285128deaea1d3c77d1a712b0d364dc84cf372fd8",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzQiLCJsYWJlbCI6IkRpc2pvaW50IHNlbGVjdGVkIGFwZXhlcyBoYXZlIGluZGVwZW5kZW50IG91dHB1dCBjb250ZXh0IiwieG1sIjoiPHI+PGEgeG1sbnM9XCJ1cm46YVwiLz48YiB4bWxucz1cInVybjpiXCIvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzBdfSx7ImtpbmQiOiJTVUJUUkVFIiwiZWxlbWVudFBhdGgiOlsxXX1dLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8YSB4bWxucz1cInVybjphXCI+PC9hPjxiIHhtbG5zPVwidXJuOmJcIj48L2I+IiwiaGV4IjoiM2M2MTIwNzg2ZDZjNmU3MzNkMjI3NTcyNmUzYTYxMjIzZTNjMmY2MTNlM2M2MjIwNzg2ZDZjNmU3MzNkMjI3NTcyNmUzYTYyMjIzZTNjMmY2MjNlIiwiYnl0ZXMiOjQyLCJzaGEyNTYiOiI0M2I3ZDM4MzZiM2VhNzYxMjNiODg0MDI4NTEyOGRlYWVhMWQzYzc3ZDFhNzEyYjBkMzY0ZGM4NGNmMzcyZmQ4In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M035",
            label = "Namespace membership is independent of prefixed attribute membership",
            input =
                XmlSelectionInput(
                    xml = """<r xmlns:p="urn:p" p:a="v"/>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(kind = "ELEMENT", elementPath = emptyList()),
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = emptyList(),
                                        namespaceUri = "urn:p",
                                        localName = "a",
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = "<r p:a=\"v\"></r>",
                    hex = "3c7220703a613d2276223e3c2f723e",
                    bytes = XML_SELECTION_M035_EXPECTED_BYTES,
                    sha256 = "a1bda0b47101a4863e338b9f74d540389489ecb83b98673f39a392556930629b",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzUiLCJsYWJlbCI6Ik5hbWVzcGFjZSBtZW1iZXJzaGlwIGlzIGluZGVwZW5kZW50IG9mIHByZWZpeGVkIGF0dHJpYnV0ZSBtZW1iZXJzaGlwIiwieG1sIjoiPHIgeG1sbnM6cD1cInVybjpwXCIgcDphPVwidlwiLz4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IkVMRU1FTlQiLCJlbGVtZW50UGF0aCI6W119LHsia2luZCI6IkFUVFJJQlVURSIsImVsZW1lbnRQYXRoIjpbXSwibmFtZXNwYWNlVXJpIjoidXJuOnAiLCJsb2NhbE5hbWUiOiJhIn1dLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8ciBwOmE9XCJ2XCI+PC9yPiIsImhleCI6IjNjNzIyMDcwM2E2MTNkMjI3NjIyM2UzYzJmNzIzZSIsImJ5dGVzIjoxNSwic2hhMjU2IjoiYTFiZGEwYjQ3MTAxYTQ4NjNlMzM4YjlmNzRkNTQwMzg5NDg5ZWNiODNiOTg2NzNmMzlhMzkyNTU2OTMwNjI5YiJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJub3RlIjoiRG8gbm90IHNpbGVudGx5IHJlcGFpciBvciB3aWRlbiBhIHJhdyBub2RlLXNldDsgaW5wdXQgYmluZGluZyB3YXMgdmFsaWQuIn0=",
        ),
        XmlSelectionVector(
            id = "M036",
            label = "Namespace atom is owned by its element even when element is omitted",
            input =
                XmlSelectionInput(
                    xml = "<r xmlns:p=\"urn:p\"/>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "NAMESPACE",
                                        elementPath = emptyList(),
                                        prefix = "p",
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = " xmlns:p=\"urn:p\"",
                    hex = "20786d6c6e733a703d2275726e3a7022",
                    bytes = XML_SELECTION_M036_EXPECTED_BYTES,
                    sha256 = "4b8edd5b4d771634a7d873d9fcd61debd7dee5f185b0cbec58a1c4d1890729b2",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzYiLCJsYWJlbCI6Ik5hbWVzcGFjZSBhdG9tIGlzIG93bmVkIGJ5IGl0cyBlbGVtZW50IGV2ZW4gd2hlbiBlbGVtZW50IGlzIG9taXR0ZWQiLCJ4bWwiOiI8ciB4bWxuczpwPVwidXJuOnBcIi8+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJOQU1FU1BBQ0UiLCJlbGVtZW50UGF0aCI6W10sInByZWZpeCI6InAifV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IiB4bWxuczpwPVwidXJuOnBcIiIsImhleCI6IjIwNzg2ZDZjNmU3MzNhNzAzZDIyNzU3MjZlM2E3MDIyIiwiYnl0ZXMiOjE2LCJzaGEyNTYiOiI0YjhlZGQ1YjRkNzcxNjM0YTdkODczZDlmY2Q2MWRlYmQ3ZGVlNWYxODViMGNiZWM1OGExYzRkMTg5MDcyOWIyIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M037",
            label = "Default clearing is determined by the nearest included output ancestor",
            input =
                XmlSelectionInput(
                    xml = """<a xmlns="urn:a"><o xmlns=""><b/></o></a>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ELEMENT_SHELL",
                                        elementPath = emptyList(),
                                        attributes = "ALL",
                                        namespaces = "ALL",
                                    ),
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = """<a xmlns="urn:a"><b xmlns=""></b></a>""",
                    hex =
                        "3c6120786d6c6e733d2275726e3a61223e3c6220786d6c6e733d22223e3c2f623e3c2f613e",
                    bytes = XML_SELECTION_M037_EXPECTED_BYTES,
                    sha256 = "c8d63b213b4afece2e59e71fa64ffb348ecec5f90f929ca6393205e4f273a402",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzciLCJsYWJlbCI6IkRlZmF1bHQgY2xlYXJpbmcgaXMgZGV0ZXJtaW5lZCBieSB0aGUgbmVhcmVzdCBpbmNsdWRlZCBvdXRwdXQgYW5jZXN0b3IiLCJ4bWwiOiI8YSB4bWxucz1cInVybjphXCI+PG8geG1sbnM9XCJcIj48Yi8+PC9vPjwvYT4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IkVMRU1FTlRfU0hFTEwiLCJlbGVtZW50UGF0aCI6W10sImF0dHJpYnV0ZXMiOiJBTEwiLCJuYW1lc3BhY2VzIjoiQUxMIn0seyJraW5kIjoiU1VCVFJFRSIsImVsZW1lbnRQYXRoIjpbMCwwXX1dLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8YSB4bWxucz1cInVybjphXCI+PGIgeG1sbnM9XCJcIj48L2I+PC9hPiIsImhleCI6IjNjNjEyMDc4NmQ2YzZlNzMzZDIyNzU3MjZlM2E2MTIyM2UzYzYyMjA3ODZkNmM2ZTczM2QyMjIyM2UzYzJmNjIzZTNjMmY2MTNlIiwiYnl0ZXMiOjM3LCJzaGEyNTYiOiJjOGQ2M2IyMTNiNGFmZWNlMmU1OWU3MWZhNjRmZmIzNDhlY2VjNWY5MGY5MjljYTYzOTMyMDVlNGYyNzNhNDAyIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
        ),
        XmlSelectionVector(
            id = "M038",
            label = "Omitted-parent rebinding restores context for the next sibling",
            input =
                XmlSelectionInput(
                    xml = """<a xmlns="urn:a"><o xmlns="urn:b"><x/></o><y/></a>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ELEMENT_SHELL",
                                        elementPath = emptyList(),
                                        attributes = "ALL",
                                        namespaces = "ALL",
                                    ),
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(1),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = """<a xmlns="urn:a"><x xmlns="urn:b"></x><y></y></a>""",
                    hex =
                        "3c6120786d6c6e733d2275726e3a61223e3c7820786d6c6e733d2275726e3a62223e3c2f783e3c793e3c2f793e3c2f613e",
                    bytes = XML_SELECTION_M038_EXPECTED_BYTES,
                    sha256 = "2b670ad96e2c2d26b620c8b55b63958e42d058fa98dae34dd790eccfb02227e5",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzgiLCJsYWJlbCI6Ik9taXR0ZWQtcGFyZW50IHJlYmluZGluZyByZXN0b3JlcyBjb250ZXh0IGZvciB0aGUgbmV4dCBzaWJsaW5nIiwieG1sIjoiPGEgeG1sbnM9XCJ1cm46YVwiPjxvIHhtbG5zPVwidXJuOmJcIj48eC8+PC9vPjx5Lz48L2E+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJFTEVNRU5UX1NIRUxMIiwiZWxlbWVudFBhdGgiOltdLCJhdHRyaWJ1dGVzIjoiQUxMIiwibmFtZXNwYWNlcyI6IkFMTCJ9LHsia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzAsMF19LHsia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzFdfV0sImV4Y2x1ZGUiOltdLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxhIHhtbG5zPVwidXJuOmFcIj48eCB4bWxucz1cInVybjpiXCI+PC94Pjx5PjwveT48L2E+IiwiaGV4IjoiM2M2MTIwNzg2ZDZjNmU3MzNkMjI3NTcyNmUzYTYxMjIzZTNjNzgyMDc4NmQ2YzZlNzMzZDIyNzU3MjZlM2E2MjIyM2UzYzJmNzgzZTNjNzkzZTNjMmY3OTNlM2MyZjYxM2UiLCJieXRlcyI6NDksInNoYTI1NiI6IjJiNjcwYWQ5NmUyYzJkMjZiNjIwYzhiNTViNjM5NThlNDJkMDU4ZmE5OGRhZTM0ZGQ3OTBlY2NmYjAyMjI3ZTUifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
        ),
        XmlSelectionVector(
            id = "M039",
            label = "C14N1.1 inherits nearest lang/space but never ancestor xml:id",
            input =
                XmlSelectionInput(
                    xml =
                        """<r xml:lang="en" xml:space="preserve" xml:id="outer"><o xml:lang="pt"><x/></o></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0, 0),
                                    ),
                                ),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = """<x xml:lang="pt" xml:space="preserve"></x>""",
                    hex =
                        "3c7820786d6c3a6c616e673d2270742220786d6c3a73706163653d227072657365727665223e3c2f783e",
                    bytes = XML_SELECTION_M039_EXPECTED_BYTES,
                    sha256 = "c01e7d393589b73a0fc8d09b8f3736211a626f8c0c67c71c0c345efc47798e23",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMzkiLCJsYWJlbCI6IkMxNE4xLjEgaW5oZXJpdHMgbmVhcmVzdCBsYW5nL3NwYWNlIGJ1dCBuZXZlciBhbmNlc3RvciB4bWw6aWQiLCJ4bWwiOiI8ciB4bWw6bGFuZz1cImVuXCIgeG1sOnNwYWNlPVwicHJlc2VydmVcIiB4bWw6aWQ9XCJvdXRlclwiPjxvIHhtbDpsYW5nPVwicHRcIj48eC8+PC9vPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IkVYUExJQ0lUX0FUT01TIiwiaW5jbHVkZSI6W3sia2luZCI6IlNVQlRSRUUiLCJlbGVtZW50UGF0aCI6WzAsMF19XSwiZXhjbHVkZSI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHggeG1sOmxhbmc9XCJwdFwiIHhtbDpzcGFjZT1cInByZXNlcnZlXCI+PC94PiIsImhleCI6IjNjNzgyMDc4NmQ2YzNhNmM2MTZlNjczZDIyNzA3NDIyMjA3ODZkNmMzYTczNzA2MTYzNjUzZDIyNzA3MjY1NzM2NTcyNzY2NTIyM2UzYzJmNzgzZSIsImJ5dGVzIjo0Miwic2hhMjU2IjoiYzAxZTdkMzkzNTg5YjczYTBmYzhkMDliOGYzNzM2MjExYTYyNmY4YzBjNjdjNzFjMGMzNDVlZmM0Nzc5OGUyMyJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
        XmlSelectionVector(
            id = "M040",
            label = "An excluded own xml:lang prevents importing a different ancestor value",
            input =
                XmlSelectionInput(
                    xml = """<r xml:lang="en"><x xml:lang="pt"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M033_INPUT_SELECTION_MODE,
                            include =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = XML_SELECTION_M033_INPUT_SELECTION_INCLUDE_0_KIND,
                                        elementPath = listOf(0),
                                    ),
                                ),
                            exclude =
                                listOf(
                                    XmlSelectionAtom(
                                        kind = "ATTRIBUTE",
                                        elementPath = listOf(0),
                                        namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                        localName = "lang",
                                    ),
                                ),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M033_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M033_EXPECTED_OUTCOME,
                    utf8 = "<x></x>",
                    hex = "3c783e3c2f783e",
                    bytes = XML_SELECTION_M040_EXPECTED_BYTES,
                    sha256 = "f61cb5a0aeeb5c226ee2b4ea2d9edc1941f7acfc869b8425942f1546fea65fad",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDAiLCJsYWJlbCI6IkFuIGV4Y2x1ZGVkIG93biB4bWw6bGFuZyBwcmV2ZW50cyBpbXBvcnRpbmcgYSBkaWZmZXJlbnQgYW5jZXN0b3IgdmFsdWUiLCJ4bWwiOiI8ciB4bWw6bGFuZz1cImVuXCI+PHggeG1sOmxhbmc9XCJwdFwiLz48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOlt7ImtpbmQiOiJTVUJUUkVFIiwiZWxlbWVudFBhdGgiOlswXX1dLCJleGNsdWRlIjpbeyJraW5kIjoiQVRUUklCVVRFIiwiZWxlbWVudFBhdGgiOlswXSwibmFtZXNwYWNlVXJpIjoiaHR0cDovL3d3dy53My5vcmcvWE1MLzE5OTgvbmFtZXNwYWNlIiwibG9jYWxOYW1lIjoibGFuZyJ9XSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8eD48L3g+IiwiaGV4IjoiM2M3ODNlM2MyZjc4M2UiLCJieXRlcyI6Nywic2hhMjU2IjoiZjYxY2I1YTBhZWViNWMyMjZlZTJiNGVhMmQ5ZWRjMTk0MWY3YWNmYzg2OWI4NDI1OTQyZjE1NDZmZWE2NWZhZCJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
        ),
    )
