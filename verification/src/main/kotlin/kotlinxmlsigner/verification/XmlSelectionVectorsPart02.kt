package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M009_EXPECTED_BYTES: Int = 296
private const val XML_SELECTION_M010_EXPECTED_BYTES: Int = 7
private const val XML_SELECTION_M011_EXPECTED_BYTES: Int = 15
private const val XML_SELECTION_M014_EXPECTED_BYTES: Int = 53
private const val XML_SELECTION_M009_INPUT_SELECTION_MODE: String = "REFERENCE"
private const val XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM: String =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
private const val XML_SELECTION_M009_EXPECTED_OUTCOME: String = "BYTES"

internal val xmlSelectionVectorsPart02: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M009",
            label = "Nested transform removes inner signature and retains outer",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="outer"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><s:Object><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="inner"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></s:Object></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 1, 0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="outer"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></s:Transform></s:Transforms></s:Reference></s:SignedInfo><s:Object></s:Object></s:Signature></r>""",
                    hex =
                        "3c723e3c733a5369676e617475726520786d6c6e733a733d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723222049643d226f75746572223e3c733a5369676e6564496e666f3e3c733a5265666572656e6365205552493d22223e3c733a5472616e73666f726d733e3c733a5472616e73666f726d20416c676f726974686d3d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723656e76656c6f7065642d7369676e6174757265223e3c2f733a5472616e73666f726d3e3c2f733a5472616e73666f726d733e3c2f733a5265666572656e63653e3c2f733a5369676e6564496e666f3e3c733a4f626a6563743e3c2f733a4f626a6563743e3c2f733a5369676e61747572653e3c2f723e",
                    bytes = XML_SELECTION_M009_EXPECTED_BYTES,
                    sha256 = "1206b29d348dd24a2fc832974a491e88a9fe1962b10d9988ca979e41a8f8ff60",
                ),
            assertions =
                XmlSelectionAssertions(
                    membership =
                        XmlSelectionMembership(
                            retainedElementPaths = listOf(listOf(0)),
                            excludedElementPaths = listOf(listOf(0, 1, 0)),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMDkiLCJsYWJlbCI6Ik5lc3RlZCB0cmFuc2Zvcm0gcmVtb3ZlcyBpbm5lciBzaWduYXR1cmUgYW5kIHJldGFpbnMgb3V0ZXIiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cIm91dGVyXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48czpPYmplY3Q+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJpbm5lclwiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9zOlNpZ25hdHVyZT48L3M6T2JqZWN0PjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxyPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwib3V0ZXJcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiPjwvczpUcmFuc2Zvcm0+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48czpPYmplY3Q+PC9zOk9iamVjdD48L3M6U2lnbmF0dXJlPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzczM2E1MzY5Njc2ZTYxNzQ3NTcyNjUyMDc4NmQ2YzZlNzMzYTczM2QyMjY4NzQ3NDcwM2EyZjJmNzc3Nzc3MmU3NzMzMmU2ZjcyNjcyZjMyMzAzMDMwMmYzMDM5MmY3ODZkNmM2NDczNjk2NzIzMjIyMDQ5NjQzZDIyNmY3NTc0NjU3MjIyM2UzYzczM2E1MzY5Njc2ZTY1NjQ0OTZlNjY2ZjNlM2M3MzNhNTI2NTY2NjU3MjY1NmU2MzY1MjA1NTUyNDkzZDIyMjIzZTNjNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDczM2UzYzczM2E1NDcyNjE2ZTczNjY2ZjcyNmQyMDQxNmM2NzZmNzI2OTc0Njg2ZDNkMjI2ODc0NzQ3MDNhMmYyZjc3Nzc3NzJlNzczMzJlNmY3MjY3MmYzMjMwMzAzMDJmMzAzOTJmNzg2ZDZjNjQ3MzY5NjcyMzY1NmU3NjY1NmM2ZjcwNjU2NDJkNzM2OTY3NmU2MTc0NzU3MjY1MjIzZTNjMmY3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkM2UzYzJmNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDczM2UzYzJmNzMzYTUyNjU2NjY1NzI2NTZlNjM2NTNlM2MyZjczM2E1MzY5Njc2ZTY1NjQ0OTZlNjY2ZjNlM2M3MzNhNGY2MjZhNjU2Mzc0M2UzYzJmNzMzYTRmNjI2YTY1NjM3NDNlM2MyZjczM2E1MzY5Njc2ZTYxNzQ3NTcyNjUzZTNjMmY3MjNlIiwiYnl0ZXMiOjI5Niwic2hhMjU2IjoiMTIwNmIyOWQzNDhkZDI0YTJmYzgzMjk3NGE0OTFlODhhOWZlMTk2MmIxMGQ5OTg4Y2E5NzllNDFhOGY4ZmY2MCJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzAsMSwwLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwibWVtYmVyc2hpcEFzc2VydGlvbnMiOnsicmV0YWluZWRFbGVtZW50UGF0aHMiOltbMF1dLCJleGNsdWRlZEVsZW1lbnRQYXRocyI6W1swLDEsMF1dfX0=",
        ),
        XmlSelectionVector(
            id = "M010",
            label = "Outer transform removes outer and nested signatures",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="outer"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><s:Object><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="inner"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></s:Object></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 = "<r></r>",
                    hex = "3c723e3c2f723e",
                    bytes = XML_SELECTION_M010_EXPECTED_BYTES,
                    sha256 = "20d13f6a6d17add4bb57119c483c110df7677045f874667a018ab2702e2f6247",
                ),
            assertions =
                XmlSelectionAssertions(
                    membership =
                        XmlSelectionMembership(
                            excludedElementPaths = listOf(listOf(0), listOf(0, 1, 0)),
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTAiLCJsYWJlbCI6Ik91dGVyIHRyYW5zZm9ybSByZW1vdmVzIG91dGVyIGFuZCBuZXN0ZWQgc2lnbmF0dXJlcyIsInhtbCI6IjxyPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwib3V0ZXJcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjxzOk9iamVjdD48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cImlubmVyXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvczpPYmplY3Q+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PC9yPiIsImhleCI6IjNjNzIzZTNjMmY3MjNlIiwiYnl0ZXMiOjcsInNoYTI1NiI6IjIwZDEzZjZhNmQxN2FkZDRiYjU3MTE5YzQ4M2MxMTBkZjc2NzcwNDVmODc0NjY3YTAxOGFiMjcwMmUyZjYyNDcifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlswLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwibWVtYmVyc2hpcEFzc2VydGlvbnMiOnsiZXhjbHVkZWRFbGVtZW50UGF0aHMiOltbMF0sWzAsMSwwXV19fQ==",
        ),
        XmlSelectionVector(
            id = "M011",
            label = "Same-document transform outside selected subtree is a no-op",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><a Id="a">v</a><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#a",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 = "<a Id=\"a\">v</a>",
                    hex = "3c612049643d2261223e763c2f613e",
                    bytes = XML_SELECTION_M011_EXPECTED_BYTES,
                    sha256 = "f399f4690c74e74354b7de1c0e64e10bb25e41fdcc5c7d14dd87347797364c03",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTEiLCJsYWJlbCI6IlNhbWUtZG9jdW1lbnQgdHJhbnNmb3JtIG91dHNpZGUgc2VsZWN0ZWQgc3VidHJlZSBpcyBhIG5vLW9wIiwieG1sIjoiPHI+PGEgSWQ9XCJhXCI+djwvYT48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPGEgSWQ9XCJhXCI+djwvYT4iLCJoZXgiOiIzYzYxMjA0OTY0M2QyMjYxMjIzZTc2M2MyZjYxM2UiLCJieXRlcyI6MTUsInNoYTI1NiI6ImYzOTlmNDY5MGM3NGU3NDM1NGI3ZGUxYzBlNjRlMTBiYjI1ZTQxZmRjYzVjN2QxNGRkODczNDc3OTczNjRjMDMifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlsxLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfX0=",
        ),
        XmlSelectionVector(
            id = "M012",
            label = "Selecting the containing signature yields empty bytes",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#s",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 = "",
                    hex = "",
                    bytes = 0,
                    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
            assertions =
                XmlSelectionAssertions(
                    membership = XmlSelectionMembership(excludedElementPaths = listOf(listOf(0))),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTIiLCJsYWJlbCI6IlNlbGVjdGluZyB0aGUgY29udGFpbmluZyBzaWduYXR1cmUgeWllbGRzIGVtcHR5IGJ5dGVzIiwieG1sIjoiPHI+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiI3MifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IiIsImhleCI6IiIsImJ5dGVzIjowLCJzaGEyNTYiOiJlM2IwYzQ0Mjk4ZmMxYzE0OWFmYmY0Yzg5OTZmYjkyNDI3YWU0MWU0NjQ5YjkzNGNhNDk1OTkxYjc4NTJiODU1In0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sIm1lbWJlcnNoaXBBc3NlcnRpb25zIjp7ImV4Y2x1ZGVkRWxlbWVudFBhdGhzIjpbWzBdXX19",
        ),
        XmlSelectionVector(
            id = "M013",
            label = "Selecting a descendant of removed signature yields empty bytes",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><x Id="x">v</x></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 = "",
                    hex = "",
                    bytes = 0,
                    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTMiLCJsYWJlbCI6IlNlbGVjdGluZyBhIGRlc2NlbmRhbnQgb2YgcmVtb3ZlZCBzaWduYXR1cmUgeWllbGRzIGVtcHR5IGJ5dGVzIiwieG1sIjoiPHI+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48eCBJZD1cInhcIj52PC94PjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeCJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiIiwiaGV4IjoiIiwiYnl0ZXMiOjAsInNoYTI1NiI6ImUzYjBjNDQyOThmYzFjMTQ5YWZiZjRjODk5NmZiOTI0MjdhZTQxZTQ2NDliOTM0Y2E0OTU5OTFiNzg1MmI4NTUifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlswLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfX0=",
        ),
        XmlSelectionVector(
            id = "M014",
            label = "Foreign namespace Signature is ordinary content",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><q:Signature xmlns:q="urn:fake"/><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M009_EXPECTED_OUTCOME,
                    utf8 = "<r><q:Signature xmlns:q=\"urn:fake\"></q:Signature></r>",
                    hex =
                        "3c723e3c713a5369676e617475726520786d6c6e733a713d2275726e3a66616b65223e3c2f713a5369676e61747572653e3c2f723e",
                    bytes = XML_SELECTION_M014_EXPECTED_BYTES,
                    sha256 = "0f65c99c1a246db1758a0ec94617f3a04ffc1c8e765311c1cef6813cf0009400",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTQiLCJsYWJlbCI6IkZvcmVpZ24gbmFtZXNwYWNlIFNpZ25hdHVyZSBpcyBvcmRpbmFyeSBjb250ZW50IiwieG1sIjoiPHI+PHE6U2lnbmF0dXJlIHhtbG5zOnE9XCJ1cm46ZmFrZVwiLz48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxyPjxxOlNpZ25hdHVyZSB4bWxuczpxPVwidXJuOmZha2VcIj48L3E6U2lnbmF0dXJlPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzcxM2E1MzY5Njc2ZTYxNzQ3NTcyNjUyMDc4NmQ2YzZlNzMzYTcxM2QyMjc1NzI2ZTNhNjY2MTZiNjUyMjNlM2MyZjcxM2E1MzY5Njc2ZTYxNzQ3NTcyNjUzZTNjMmY3MjNlIiwiYnl0ZXMiOjUzLCJzaGEyNTYiOiIwZjY1Yzk5YzFhMjQ2ZGIxNzU4YTBlYzk0NjE3ZjNhMDRmZmMxYzhlNzY1MzExYzFjZWY2ODEzY2YwMDA5NDAwIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMSwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M015",
            label = "Transform under a non-DSig Signature is rejected",
            input =
                XmlSelectionInput(
                    xml =
                        """<q:Signature xmlns:q="urn:fake" xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></q:Signature>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = "REJECT",
                    reason = "INVALID_TRANSFORM_CONTEXT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTUiLCJsYWJlbCI6IlRyYW5zZm9ybSB1bmRlciBhIG5vbi1EU2lnIFNpZ25hdHVyZSBpcyByZWplY3RlZCIsInhtbCI6IjxxOlNpZ25hdHVyZSB4bWxuczpxPVwidXJuOmZha2VcIiB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwic1wiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9xOlNpZ25hdHVyZT4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJJTlZBTElEX1RSQU5TRk9STV9DT05URVhUIiwibm9QYXJ0aWFsT3V0cHV0Ijp0cnVlLCJzYWZlRGlhZ25vc3RpY3MiOnRydWV9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwibm90ZSI6IlRyYW5zZm9ybSBhbmQgU2lnbmVkSW5mbyBuYW1lcyByZW1haW4gaW4gdGhlIERTaWcgbmFtZXNwYWNlLiBPbmx5IHRoZSBjb250YWluaW5nIFNpZ25hdHVyZSBoYXMgdGhlIHdyb25nIGV4cGFuZGVkIG5hbWUuIn0=",
        ),
        XmlSelectionVector(
            id = "M016",
            label = "Foreign snapshot transform key is rejected",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M009_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M009_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M009_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = "REJECT",
                    reason = "FOREIGN_SNAPSHOT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            assertions =
                XmlSelectionAssertions(
                    operation =
                        XmlSelectionOperation(
                            kind = "TRANSFORM_KEY_FROM_FRESH_PARSE_OF_IDENTICAL_XML",
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTYiLCJsYWJlbCI6IkZvcmVpZ24gc25hcHNob3QgdHJhbnNmb3JtIGtleSBpcyByZWplY3RlZCIsInhtbCI6IjxyPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwic1wiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiRk9SRUlHTl9TTkFQU0hPVCIsIm5vUGFydGlhbE91dHB1dCI6dHJ1ZSwic2FmZURpYWdub3N0aWNzIjp0cnVlfSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlswLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwib3BlcmF0aW9uIjp7ImtpbmQiOiJUUkFOU0ZPUk1fS0VZX0ZST01fRlJFU0hfUEFSU0VfT0ZfSURFTlRJQ0FMX1hNTCJ9fQ==",
        ),
    )
