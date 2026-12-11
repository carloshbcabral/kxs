package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M018_EXPECTED_BYTES: Int = 289
private const val XML_SELECTION_M022_EXPECTED_BYTES: Int = 14
private const val XML_SELECTION_M023_EXPECTED_BYTES: Int = 32
private const val XML_SELECTION_M024_EXPECTED_BYTES: Int = 21
private const val XML_SELECTION_M017_INPUT_SELECTION_MODE: String = "REFERENCE"
private const val XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM: String =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
private const val XML_SELECTION_M017_EXPECTED_OUTCOME: String = "REJECT"
private const val XML_SELECTION_M018_EXPECTED_OUTCOME: String = "BYTES"

internal val xmlSelectionVectorsPart03: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M017",
            label = "No containing Signature fails closed",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Transform xmlns:s="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M017_EXPECTED_OUTCOME,
                    reason = "INVALID_TRANSFORM_CONTEXT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTciLCJsYWJlbCI6Ik5vIGNvbnRhaW5pbmcgU2lnbmF0dXJlIGZhaWxzIGNsb3NlZCIsInhtbCI6IjxyPjxzOlRyYW5zZm9ybSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJJTlZBTElEX1RSQU5TRk9STV9DT05URVhUIiwibm9QYXJ0aWFsT3V0cHV0Ijp0cnVlLCJzYWZlRGlhZ25vc3RpY3MiOnRydWV9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfX0=",
        ),
        XmlSelectionVector(
            id = "M018",
            label = "Nearest containing signature is selected despite outer transform",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="outer"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><s:Object><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="inner"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></s:Object></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#outer",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 1, 0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M018_EXPECTED_OUTCOME,
                    utf8 =
                        """<s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="outer"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></s:Transform></s:Transforms></s:Reference></s:SignedInfo><s:Object></s:Object></s:Signature>""",
                    hex =
                        "3c733a5369676e617475726520786d6c6e733a733d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723222049643d226f75746572223e3c733a5369676e6564496e666f3e3c733a5265666572656e6365205552493d22223e3c733a5472616e73666f726d733e3c733a5472616e73666f726d20416c676f726974686d3d22687474703a2f2f7777772e77332e6f72672f323030302f30392f786d6c6473696723656e76656c6f7065642d7369676e6174757265223e3c2f733a5472616e73666f726d3e3c2f733a5472616e73666f726d733e3c2f733a5265666572656e63653e3c2f733a5369676e6564496e666f3e3c733a4f626a6563743e3c2f733a4f626a6563743e3c2f733a5369676e61747572653e",
                    bytes = XML_SELECTION_M018_EXPECTED_BYTES,
                    sha256 = "ff8db14bed56d69c0aa99bdd642b1afc566a44cc597bac3431be9b03c7612086",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTgiLCJsYWJlbCI6Ik5lYXJlc3QgY29udGFpbmluZyBzaWduYXR1cmUgaXMgc2VsZWN0ZWQgZGVzcGl0ZSBvdXRlciB0cmFuc2Zvcm0iLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cIm91dGVyXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48czpPYmplY3Q+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJpbm5lclwiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9zOlNpZ25hdHVyZT48L3M6T2JqZWN0PjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjb3V0ZXIifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwib3V0ZXJcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiPjwvczpUcmFuc2Zvcm0+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48czpPYmplY3Q+PC9zOk9iamVjdD48L3M6U2lnbmF0dXJlPiIsImhleCI6IjNjNzMzYTUzNjk2NzZlNjE3NDc1NzI2NTIwNzg2ZDZjNmU3MzNhNzMzZDIyNjg3NDc0NzAzYTJmMmY3Nzc3NzcyZTc3MzMyZTZmNzI2NzJmMzIzMDMwMzAyZjMwMzkyZjc4NmQ2YzY0NzM2OTY3MjMyMjIwNDk2NDNkMjI2Zjc1NzQ2NTcyMjIzZTNjNzMzYTUzNjk2NzZlNjU2NDQ5NmU2NjZmM2UzYzczM2E1MjY1NjY2NTcyNjU2ZTYzNjUyMDU1NTI0OTNkMjIyMjNlM2M3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkNzMzZTNjNzMzYTU0NzI2MTZlNzM2NjZmNzI2ZDIwNDE2YzY3NmY3MjY5NzQ2ODZkM2QyMjY4NzQ3NDcwM2EyZjJmNzc3Nzc3MmU3NzMzMmU2ZjcyNjcyZjMyMzAzMDMwMmYzMDM5MmY3ODZkNmM2NDczNjk2NzIzNjU2ZTc2NjU2YzZmNzA2NTY0MmQ3MzY5Njc2ZTYxNzQ3NTcyNjUyMjNlM2MyZjczM2E1NDcyNjE2ZTczNjY2ZjcyNmQzZTNjMmY3MzNhNTQ3MjYxNmU3MzY2NmY3MjZkNzMzZTNjMmY3MzNhNTI2NTY2NjU3MjY1NmU2MzY1M2UzYzJmNzMzYTUzNjk2NzZlNjU2NDQ5NmU2NjZmM2UzYzczM2E0ZjYyNmE2NTYzNzQzZTNjMmY3MzNhNGY2MjZhNjU2Mzc0M2UzYzJmNzMzYTUzNjk2NzZlNjE3NDc1NzI2NTNlIiwiYnl0ZXMiOjI4OSwic2hhMjU2IjoiZmY4ZGIxNGJlZDU2ZDY5YzBhYTk5YmRkNjQyYjFhZmM1NjZhNDRjYzU5N2JhYzM0MzFiZTliMDNjNzYxMjA4NiJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzAsMSwwLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfX0=",
        ),
        XmlSelectionVector(
            id = "M019",
            label = "Duplicate ID inside removed signature is still rejected",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><x Id="x"/><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo><y Id="x"/></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M017_EXPECTED_OUTCOME,
                    reason = "DUPLICATE_ID",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMTkiLCJsYWJlbCI6IkR1cGxpY2F0ZSBJRCBpbnNpZGUgcmVtb3ZlZCBzaWduYXR1cmUgaXMgc3RpbGwgcmVqZWN0ZWQiLCJ4bWwiOiI8cj48eCBJZD1cInhcIi8+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48eSBJZD1cInhcIi8+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiN4In0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJEVVBMSUNBVEVfSUQiLCJub1BhcnRpYWxPdXRwdXQiOnRydWUsInNhZmVEaWFnbm9zdGljcyI6dHJ1ZX0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMSwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M020",
            label = "Invalid namespace in removed subtree is rejected",
            input =
                XmlSelectionInput(
                    xml = "<r><s:Signature xmlns:s=\"relative\"/></r>",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            unresolvedTransformLocation = "inside-invalid-input",
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M017_EXPECTED_OUTCOME,
                    reason = "INVALID_NAMESPACE",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjAiLCJsYWJlbCI6IkludmFsaWQgbmFtZXNwYWNlIGluIHJlbW92ZWQgc3VidHJlZSBpcyByZWplY3RlZCIsInhtbCI6IjxyPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwicmVsYXRpdmVcIi8+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IklOVkFMSURfTkFNRVNQQUNFIiwibm9QYXJ0aWFsT3V0cHV0Ijp0cnVlLCJzYWZlRGlhZ25vc3RpY3MiOnRydWV9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ1bnJlc29sdmVkVHJhbnNmb3JtTG9jYXRpb24iOiJpbnNpZGUtaW52YWxpZC1pbnB1dCJ9fQ==",
        ),
        XmlSelectionVector(
            id = "M021",
            label = "DTD rejection is unchanged",
            input =
                XmlSelectionInput(
                    xml =
                        """<!DOCTYPE r [<!ENTITY e "v">]><r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M017_EXPECTED_OUTCOME,
                    reason = "DTD_FORBIDDEN",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjEiLCJsYWJlbCI6IkRURCByZWplY3Rpb24gaXMgdW5jaGFuZ2VkIiwieG1sIjoiPCFET0NUWVBFIHIgWzwhRU5USVRZIGUgXCJ2XCI+XT48cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IkRURF9GT1JCSURERU4iLCJub1BhcnRpYWxPdXRwdXQiOnRydWUsInNhZmVEaWFnbm9zdGljcyI6dHJ1ZX0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M022",
            label = "Enveloped cannot resurrect comment removed by shortname",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><x Id="x"><!--c--><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></x></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M018_EXPECTED_OUTCOME,
                    utf8 = "<x Id=\"x\"></x>",
                    hex = "3c782049643d2278223e3c2f783e",
                    bytes = XML_SELECTION_M022_EXPECTED_BYTES,
                    sha256 = "cfaf5be390c4a66525a7e20a25e0de87c4475d7b5a6c5afb9ee0042c15db709b",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjIiLCJsYWJlbCI6IkVudmVsb3BlZCBjYW5ub3QgcmVzdXJyZWN0IGNvbW1lbnQgcmVtb3ZlZCBieSBzaG9ydG5hbWUiLCJ4bWwiOiI8cj48eCBJZD1cInhcIj48IS0tYy0tPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwic1wiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9zOlNpZ25hdHVyZT48L3g+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeCJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOnRydWUsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8eCBJZD1cInhcIj48L3g+IiwiaGV4IjoiM2M3ODIwNDk2NDNkMjI3ODIyM2UzYzJmNzgzZSIsImJ5dGVzIjoxNCwic2hhMjU2IjoiY2ZhZjViZTM5MGM0YTY2NTI1YTdlMjBhMjVlMGRlODdjNDQ3NWQ3YjVhNmM1YWZiOWVlMDA0MmMxNWRiNzA5YiJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzAsMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M023",
            label = "Eligible comments outside signature remain selected",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><!--before--><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature><!--after--></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#xpointer(/)",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = true,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M018_EXPECTED_OUTCOME,
                    utf8 = "<r><!--before--><!--after--></r>",
                    hex = "3c723e3c212d2d6265666f72652d2d3e3c212d2d61667465722d2d3e3c2f723e",
                    bytes = XML_SELECTION_M023_EXPECTED_BYTES,
                    sha256 = "8bd42f59b889f5b6852994e25665b430d50c4d7c4cd44abc34c9ec2bfd34cfd0",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjMiLCJsYWJlbCI6IkVsaWdpYmxlIGNvbW1lbnRzIG91dHNpZGUgc2lnbmF0dXJlIHJlbWFpbiBzZWxlY3RlZCIsInhtbCI6IjxyPjwhLS1iZWZvcmUtLT48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PCEtLWFmdGVyLS0+PC9yPiIsInNlbGVjdGlvbiI6eyJtb2RlIjoiUkVGRVJFTkNFIiwicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoLykifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjp0cnVlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPHI+PCEtLWJlZm9yZS0tPjwhLS1hZnRlci0tPjwvcj4iLCJoZXgiOiIzYzcyM2UzYzIxMmQyZDYyNjU2NjZmNzI2NTJkMmQzZTNjMjEyZDJkNjE2Njc0NjU3MjJkMmQzZTNjMmY3MjNlIiwiYnl0ZXMiOjMyLCJzaGEyNTYiOiI4YmQ0MmY1OWI4ODlmNWI2ODUyOTk0ZTI1NjY1YjQzMGQ1MGM0ZDdjNGNkNDRhYmMzNGM5ZWMyYmZkMzRjZmQwIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
        XmlSelectionVector(
            id = "M024",
            label = "Outside PI separators use original document-element position",
            input =
                XmlSelectionInput(
                    xml =
                        """<?before?><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature><?after?>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M017_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#xpointer(/)",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M017_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M017_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M018_EXPECTED_OUTCOME,
                    utf8 = "<?before?>\n\n<?after?>",
                    hex = "3c3f6265666f72653f3e0a0a3c3f61667465723f3e",
                    bytes = XML_SELECTION_M024_EXPECTED_BYTES,
                    sha256 = "c7285e8a4cd8744b3bce9b8bfe3cb32df953e0d613efb6b627504034ab85bd35",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wMjQiLCJsYWJlbCI6Ik91dHNpZGUgUEkgc2VwYXJhdG9ycyB1c2Ugb3JpZ2luYWwgZG9jdW1lbnQtZWxlbWVudCBwb3NpdGlvbiIsInhtbCI6Ijw/YmVmb3JlPz48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PD9hZnRlcj8+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiN4cG9pbnRlcigvKSJ9LCJjYW5vbmljYWxpemF0aW9uIjp7ImFsZ29yaXRobSI6IklOQ0xVU0lWRV8xXzEiLCJpbmNsdWRlQ29tbWVudHMiOmZhbHNlLCJpbmNsdXNpdmVOYW1lc3BhY2VQcmVmaXhlcyI6W119LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQllURVMiLCJ1dGY4IjoiPD9iZWZvcmU/PlxuXG48P2FmdGVyPz4iLCJoZXgiOiIzYzNmNjI2NTY2NmY3MjY1M2YzZTBhMGEzYzNmNjE2Njc0NjU3MjNmM2UiLCJieXRlcyI6MjEsInNoYTI1NiI6ImM3Mjg1ZThhNGNkODc0NGIzYmNlOWI4YmZlM2NiMzJkZjk1M2UwZDYxM2VmYjZiNjI3NTA0MDM0YWI4NWJkMzUifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlswLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX19",
        ),
    )
