package kotlinxmlsigner.verification

// Generated synthetic fixtures: Apache-2.0; matrix xml-selection-enveloped-v2.
// Matrix SHA-256: 62619468aeab09e1a79c4e3fc317c8ce2f69efcd29f5ae66acb0db29ac11d733. Regenerate with
// the private fixture renderer.
private const val XML_SELECTION_M049_INPUT_LIMITS_MAX_NODES: Int = 3
private const val XML_SELECTION_M049_EXPECTED_BYTES: Int = 15
private const val XML_SELECTION_M051_INPUT_LIMITS_MAX_OUTPUT_BYTES: Int = 14
private const val XML_SELECTION_M051_EXPECTED_BYTES: Int = 14
private const val XML_SELECTION_M052_INPUT_LIMITS_MAX_OUTPUT_BYTES: Int = 13
private const val XML_SELECTION_M056_EXPECTED_BYTES: Int = 14
private const val XML_SELECTION_M049_INPUT_XML: String = "<r><x>t</x></r>"
private const val XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM: String = "INCLUSIVE_1_1"
private const val XML_SELECTION_M049_EXPECTED_OUTCOME: String = "BYTES"
private const val XML_SELECTION_M050_EXPECTED_OUTCOME: String = "REJECT"
private const val XML_SELECTION_M051_INPUT_SELECTION_MODE: String = "REFERENCE"
private const val XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM: String =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
private const val XML_SELECTION_M053_INPUT_XML: String =
    """<r><x Id="x"/><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>"""

internal val xmlSelectionVectorsPart07: List<XmlSelectionVector> =
    listOf(
        XmlSelectionVector(
            id = "M049",
            label = "Exact full-input node budget succeeds even for later selection",
            input =
                XmlSelectionInput(
                    xml = XML_SELECTION_M049_INPUT_XML,
                    selection = XmlSelectionSpec(mode = "ROOT_SUBTREE", isCommentsEligible = true),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    limits =
                        XmlSelectionLimits(maxNodes = XML_SELECTION_M049_INPUT_LIMITS_MAX_NODES),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M049_EXPECTED_OUTCOME,
                    utf8 = XML_SELECTION_M049_INPUT_XML,
                    hex = "3c723e3c783e743c2f783e3c2f723e",
                    bytes = XML_SELECTION_M049_EXPECTED_BYTES,
                    sha256 = "07aaa0cbd95eccaba31e5cf616d8d7b1f1fa428108918d80a39c1c664c30c6d1",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNDkiLCJsYWJlbCI6IkV4YWN0IGZ1bGwtaW5wdXQgbm9kZSBidWRnZXQgc3VjY2VlZHMgZXZlbiBmb3IgbGF0ZXIgc2VsZWN0aW9uIiwieG1sIjoiPHI+PHg+dDwveD48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJST09UX1NVQlRSRUUiLCJjb21tZW50c0VsaWdpYmxlIjp0cnVlfSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6IjxyPjx4PnQ8L3g+PC9yPiIsImhleCI6IjNjNzIzZTNjNzgzZTc0M2MyZjc4M2UzYzJmNzIzZSIsImJ5dGVzIjoxNSwic2hhMjU2IjoiMDdhYWEwY2JkOTVlY2NhYmEzMWU1Y2Y2MTZkOGQ3YjFmMWZhNDI4MTA4OTE4ZDgwYTM5YzFjNjY0YzMwYzZkMSJ9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJsaW1pdHMiOnsibWF4Tm9kZXMiOjN9fQ==",
        ),
        XmlSelectionVector(
            id = "M050",
            label = "Full-input node excess rejects before selection",
            input =
                XmlSelectionInput(
                    xml = XML_SELECTION_M049_INPUT_XML,
                    selection =
                        XmlSelectionSpec(
                            mode = "EXPLICIT_ATOMS",
                            include = emptyList(),
                            exclude = emptyList(),
                            isCommentsEligible = true,
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    limits = XmlSelectionLimits(maxNodes = 2),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M050_EXPECTED_OUTCOME,
                    reason = "NODE_LIMIT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTAiLCJsYWJlbCI6IkZ1bGwtaW5wdXQgbm9kZSBleGNlc3MgcmVqZWN0cyBiZWZvcmUgc2VsZWN0aW9uIiwieG1sIjoiPHI+PHg+dDwveD48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJFWFBMSUNJVF9BVE9NUyIsImluY2x1ZGUiOltdLCJleGNsdWRlIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJOT0RFX0xJTUlUIiwibm9QYXJ0aWFsT3V0cHV0Ijp0cnVlLCJzYWZlRGlhZ25vc3RpY3MiOnRydWV9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJsaW1pdHMiOnsibWF4Tm9kZXMiOjJ9fQ==",
        ),
        XmlSelectionVector(
            id = "M051",
            label = "Exact canonical output budget after real signature removal",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature><x/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                    limits =
                        XmlSelectionLimits(
                            maxOutputBytes = XML_SELECTION_M051_INPUT_LIMITS_MAX_OUTPUT_BYTES,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M049_EXPECTED_OUTCOME,
                    utf8 = "<r><x></x></r>",
                    hex = "3c723e3c783e3c2f783e3c2f723e",
                    bytes = XML_SELECTION_M051_EXPECTED_BYTES,
                    sha256 = "e748455120be58670b0690fb2e186ebba1c443e8a3febb3bfe2dc5b69ff033b3",
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTEiLCJsYWJlbCI6IkV4YWN0IGNhbm9uaWNhbCBvdXRwdXQgYnVkZ2V0IGFmdGVyIHJlYWwgc2lnbmF0dXJlIHJlbW92YWwiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PHgvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJCWVRFUyIsInV0ZjgiOiI8cj48eD48L3g+PC9yPiIsImhleCI6IjNjNzIzZTNjNzgzZTNjMmY3ODNlM2MyZjcyM2UiLCJieXRlcyI6MTQsInNoYTI1NiI6ImU3NDg0NTUxMjBiZTU4NjcwYjA2OTBmYjJlMTg2ZWJiYTFjNDQzZThhM2ZlYmIzYmZlMmRjNWI2OWZmMDMzYjMifSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlswLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwibGltaXRzIjp7Im1heE91dHB1dEJ5dGVzIjoxNH19",
        ),
        XmlSelectionVector(
            id = "M052",
            label = "Output budget one below exact result rejects without partial output",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature><x/></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(0, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                    limits =
                        XmlSelectionLimits(
                            maxOutputBytes = XML_SELECTION_M052_INPUT_LIMITS_MAX_OUTPUT_BYTES,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M050_EXPECTED_OUTCOME,
                    reason = "OUTPUT_LIMIT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTIiLCJsYWJlbCI6Ik91dHB1dCBidWRnZXQgb25lIGJlbG93IGV4YWN0IHJlc3VsdCByZWplY3RzIHdpdGhvdXQgcGFydGlhbCBvdXRwdXQiLCJ4bWwiOiI8cj48czpTaWduYXR1cmUgeG1sbnM6cz1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNcIiBJZD1cInNcIj48czpTaWduZWRJbmZvPjxzOlJlZmVyZW5jZSBVUkk9XCJcIj48czpUcmFuc2Zvcm1zPjxzOlRyYW5zZm9ybSBBbGdvcml0aG09XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZVwiLz48L3M6VHJhbnNmb3Jtcz48L3M6UmVmZXJlbmNlPjwvczpTaWduZWRJbmZvPjwvczpTaWduYXR1cmU+PHgvPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJPVVRQVVRfTElNSVQiLCJub1BhcnRpYWxPdXRwdXQiOnRydWUsInNhZmVEaWFnbm9zdGljcyI6dHJ1ZX0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMCwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sImxpbWl0cyI6eyJtYXhPdXRwdXRCeXRlcyI6MTN9fQ==",
        ),
        XmlSelectionVector(
            id = "M053",
            label = "Removing a signature cannot bypass full-document ID claim limits",
            input =
                XmlSelectionInput(
                    xml = XML_SELECTION_M053_INPUT_XML,
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                    referenceLimits = XmlSelectionReferenceLimits(maxIdClaims = 1),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M050_EXPECTED_OUTCOME,
                    reason = "ID_LIMIT",
                    hasNoPartialOutput = true,
                    hasSafeDiagnostics = true,
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTMiLCJsYWJlbCI6IlJlbW92aW5nIGEgc2lnbmF0dXJlIGNhbm5vdCBieXBhc3MgZnVsbC1kb2N1bWVudCBJRCBjbGFpbSBsaW1pdHMiLCJ4bWwiOiI8cj48eCBJZD1cInhcIi8+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiI3gifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IklEX0xJTUlUIiwibm9QYXJ0aWFsT3V0cHV0Ijp0cnVlLCJzYWZlRGlhZ25vc3RpY3MiOnRydWV9LCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQiLCJ0cmFuc2Zvcm0iOnsiYWxnb3JpdGhtIjoiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmUiLCJ0cmFuc2Zvcm1FbGVtZW50UGF0aCI6WzEsMCwwLDAsMF0sImRlcml2ZU5lYXJlc3RTaWduYXR1cmUiOnRydWV9LCJyZWZlcmVuY2VMaW1pdHMiOnsibWF4SWRDbGFpbXMiOjF9fQ==",
        ),
        XmlSelectionVector(
            id = "M054",
            label = "Cancellation during actual selection traversal propagates",
            input =
                XmlSelectionInput(
                    xml =
                        """<r><o><x/></o><s:Signature xmlns:s="http://www.w3.org/2000/09/xmldsig#" Id="s"><s:SignedInfo><s:Reference URI=""><s:Transforms><s:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></s:Transforms></s:Reference></s:SignedInfo></s:Signature></r>""",
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = "CANCELLED",
                    hasCheckpointObservedAfterTraversalStarted = true,
                    hasNoPartialOutput = true,
                ),
            assertions =
                XmlSelectionAssertions(
                    operation =
                        XmlSelectionOperation(
                            kind = "CANCEL_ON_REAL_MEMBERSHIP_OR_WRITER_CHECKPOINT",
                            minimumCompletedVisits = 2,
                            workerDispatcher = "OWNED_TEST_WORKER",
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTQiLCJsYWJlbCI6IkNhbmNlbGxhdGlvbiBkdXJpbmcgYWN0dWFsIHNlbGVjdGlvbiB0cmF2ZXJzYWwgcHJvcGFnYXRlcyIsInhtbCI6IjxyPjxvPjx4Lz48L28+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJDQU5DRUxMRUQiLCJjaGVja3BvaW50T2JzZXJ2ZWRBZnRlclRyYXZlcnNhbFN0YXJ0ZWQiOnRydWUsIm5vUGFydGlhbE91dHB1dCI6dHJ1ZX0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMSwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sIm9wZXJhdGlvbiI6eyJraW5kIjoiQ0FOQ0VMX09OX1JFQUxfTUVNQkVSU0hJUF9PUl9XUklURVJfQ0hFQ0tQT0lOVCIsIm1pbmltdW1Db21wbGV0ZWRWaXNpdHMiOjIsIndvcmtlckRpc3BhdGNoZXIiOiJPV05FRF9URVNUX1dPUktFUiJ9fQ==",
        ),
        XmlSelectionVector(
            id = "M055",
            label = "Concurrent equal snapshots retain isolated identities and indexes",
            input =
                XmlSelectionInput(
                    xml = XML_SELECTION_M053_INPUT_XML,
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = "ISOLATED_CONCURRENT_SELECTIONS",
                    sameBytes = "<x Id=\"x\"></x>",
                    hasDifferentOwners = true,
                    hasForeignKeysRejected = true,
                ),
            assertions =
                XmlSelectionAssertions(
                    operation =
                        XmlSelectionOperation(
                            kind = "CONCURRENT_TWO_FRESH_SNAPSHOTS",
                            iterations = 2,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTUiLCJsYWJlbCI6IkNvbmN1cnJlbnQgZXF1YWwgc25hcHNob3RzIHJldGFpbiBpc29sYXRlZCBpZGVudGl0aWVzIGFuZCBpbmRleGVzIiwieG1sIjoiPHI+PHggSWQ9XCJ4XCIvPjxzOlNpZ25hdHVyZSB4bWxuczpzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiIElkPVwic1wiPjxzOlNpZ25lZEluZm8+PHM6UmVmZXJlbmNlIFVSST1cIlwiPjxzOlRyYW5zZm9ybXM+PHM6VHJhbnNmb3JtIEFsZ29yaXRobT1cImh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlXCIvPjwvczpUcmFuc2Zvcm1zPjwvczpSZWZlcmVuY2U+PC9zOlNpZ25lZEluZm8+PC9zOlNpZ25hdHVyZT48L3I+Iiwic2VsZWN0aW9uIjp7Im1vZGUiOiJSRUZFUkVOQ0UiLCJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiN4In0sImNhbm9uaWNhbGl6YXRpb24iOnsiYWxnb3JpdGhtIjoiSU5DTFVTSVZFXzFfMSIsImluY2x1ZGVDb21tZW50cyI6ZmFsc2UsImluY2x1c2l2ZU5hbWVzcGFjZVByZWZpeGVzIjpbXX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJJU09MQVRFRF9DT05DVVJSRU5UX1NFTEVDVElPTlMiLCJzYW1lQnl0ZXMiOiI8eCBJZD1cInhcIj48L3g+IiwiZGlmZmVyZW50T3duZXJzIjp0cnVlLCJmb3JlaWduS2V5c1JlamVjdGVkIjp0cnVlfSwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIiwidHJhbnNmb3JtIjp7ImFsZ29yaXRobSI6Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIiwidHJhbnNmb3JtRWxlbWVudFBhdGgiOlsxLDAsMCwwLDBdLCJkZXJpdmVOZWFyZXN0U2lnbmF0dXJlIjp0cnVlfSwib3BlcmF0aW9uIjp7ImtpbmQiOiJDT05DVVJSRU5UX1RXT19GUkVTSF9TTkFQU0hPVFMiLCJpdGVyYXRpb25zIjoyfX0=",
        ),
        XmlSelectionVector(
            id = "M056",
            label = "Owned membership and ID policies do not retain mutable caller collections",
            input =
                XmlSelectionInput(
                    xml = XML_SELECTION_M053_INPUT_XML,
                    selection =
                        XmlSelectionSpec(
                            mode = XML_SELECTION_M051_INPUT_SELECTION_MODE,
                            isPresent = true,
                            value = "#x",
                        ),
                    canonicalization =
                        XmlSelectionCanonicalization(
                            algorithm = XML_SELECTION_M049_INPUT_CANONICALIZATION_ALGORITHM,
                            isIncludingComments = false,
                            inclusiveNamespacePrefixes = emptyList(),
                        ),
                    transform =
                        XmlSelectionTransform(
                            algorithm = XML_SELECTION_M051_INPUT_TRANSFORM_ALGORITHM,
                            transformElementPath = listOf(1, 0, 0, 0, 0),
                            isDerivingNearestSignature = true,
                        ),
                ),
            expected =
                XmlSelectionExpected(
                    outcome = XML_SELECTION_M049_EXPECTED_OUTCOME,
                    utf8 = "<x Id=\"x\"></x>",
                    hex = "3c782049643d2278223e3c2f783e",
                    bytes = XML_SELECTION_M056_EXPECTED_BYTES,
                    sha256 = "cfaf5be390c4a66525a7e20a25e0de87c4475d7b5a6c5afb9ee0042c15db709b",
                ),
            assertions =
                XmlSelectionAssertions(
                    operation =
                        XmlSelectionOperation(
                            kind = "MUTATE_INPUT_POLICY_AND_KEY_COLLECTIONS_AFTER_FREEZE",
                            mutation = "clear registrations and replace source key in caller lists",
                            isRequiringSnapshotStable = true,
                        ),
                ),
            sourceJsonBase64 =
                "eyJpZCI6Ik0wNTYiLCJsYWJlbCI6Ik93bmVkIG1lbWJlcnNoaXAgYW5kIElEIHBvbGljaWVzIGRvIG5vdCByZXRhaW4gbXV0YWJsZSBjYWxsZXIgY29sbGVjdGlvbnMiLCJ4bWwiOiI8cj48eCBJZD1cInhcIi8+PHM6U2lnbmF0dXJlIHhtbG5zOnM9XCJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjXCIgSWQ9XCJzXCI+PHM6U2lnbmVkSW5mbz48czpSZWZlcmVuY2UgVVJJPVwiXCI+PHM6VHJhbnNmb3Jtcz48czpUcmFuc2Zvcm0gQWxnb3JpdGhtPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI2VudmVsb3BlZC1zaWduYXR1cmVcIi8+PC9zOlRyYW5zZm9ybXM+PC9zOlJlZmVyZW5jZT48L3M6U2lnbmVkSW5mbz48L3M6U2lnbmF0dXJlPjwvcj4iLCJzZWxlY3Rpb24iOnsibW9kZSI6IlJFRkVSRU5DRSIsInByZXNlbnQiOnRydWUsInZhbHVlIjoiI3gifSwiY2Fub25pY2FsaXphdGlvbiI6eyJhbGdvcml0aG0iOiJJTkNMVVNJVkVfMV8xIiwiaW5jbHVkZUNvbW1lbnRzIjpmYWxzZSwiaW5jbHVzaXZlTmFtZXNwYWNlUHJlZml4ZXMiOltdfSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkJZVEVTIiwidXRmOCI6Ijx4IElkPVwieFwiPjwveD4iLCJoZXgiOiIzYzc4MjA0OTY0M2QyMjc4MjIzZTNjMmY3ODNlIiwiYnl0ZXMiOjE0LCJzaGEyNTYiOiJjZmFmNWJlMzkwYzRhNjY1MjVhN2UyMGEyNWUwZGU4N2M0NDc1ZDdiNWE2YzVhZmI5ZWUwMDQyYzE1ZGI3MDliIn0sInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCIsInRyYW5zZm9ybSI6eyJhbGdvcml0aG0iOiJodHRwOi8vd3d3LnczLm9yZy8yMDAwLzA5L3htbGRzaWcjZW52ZWxvcGVkLXNpZ25hdHVyZSIsInRyYW5zZm9ybUVsZW1lbnRQYXRoIjpbMSwwLDAsMCwwXSwiZGVyaXZlTmVhcmVzdFNpZ25hdHVyZSI6dHJ1ZX0sIm9wZXJhdGlvbiI6eyJraW5kIjoiTVVUQVRFX0lOUFVUX1BPTElDWV9BTkRfS0VZX0NPTExFQ1RJT05TX0FGVEVSX0ZSRUVaRSIsIm11dGF0aW9uIjoiY2xlYXIgcmVnaXN0cmF0aW9ucyBhbmQgcmVwbGFjZSBzb3VyY2Uga2V5IGluIGNhbGxlciBsaXN0cyIsInJlcXVpcmVTbmFwc2hvdFN0YWJsZSI6dHJ1ZX19",
        ),
    )
