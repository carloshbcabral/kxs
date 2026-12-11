package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors3 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R021",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_COMMENTED_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.DOCUMENT,
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        canonicalWithComments = XML_REFERENCE_FIXTURE_DOCUMENT_WITHOUT_COMMENTS,
                        canonicalWithoutComments = XML_REFERENCE_FIXTURE_DOCUMENT_WITHOUT_COMMENTS,
                        hasDocumentPiRequirement = true,
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjEiLCJuYW1lIjoiRW1wdHkgVVJJIHN0cmlwcyBjb21tZW50cyIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6Ijw/YmVmb3JlIHA/PjwhLS1iZWZvcmUtLT48cj48YSBJZD1cImFcIj48IS0taW5zaWRlLS0+djwvYT48L3I+PCEtLWFmdGVyLS0+PD9hZnRlciBwPz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRE9DVU1FTlQiLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZSwiZG9jdW1lbnRQaXNJbmNsdWRlZCI6dHJ1ZSwiaW5jbHVzaXZlMTBDYW5vbmljYWxXaXRoQ29tbWVudHNSZXF1ZXN0ZWQiOiI8P2JlZm9yZSBwPz5cbjxyPjxhIElkPVwiYVwiPnY8L2E+PC9yPlxuPD9hZnRlciBwPz4iLCJpbmNsdXNpdmUxMENhbm9uaWNhbFdpdGhvdXRDb21tZW50cyI6Ijw/YmVmb3JlIHA/PlxuPHI+PGEgSWQ9XCJhXCI+djwvYT48L3I+XG48P2FmdGVyIHA/PiJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R022",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_COMMENTED_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#a",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = listOf(0),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        canonicalWithComments = XML_REFERENCE_FIXTURE_ELEMENT_WITHOUT_COMMENTS,
                        canonicalWithoutComments = XML_REFERENCE_FIXTURE_ELEMENT_WITHOUT_COMMENTS,
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjIiLCJuYW1lIjoiU2hvcnRuYW1lIHN0cmlwcyBzb3VyY2UgY29tbWVudHMiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8P2JlZm9yZSBwPz48IS0tYmVmb3JlLS0+PHI+PGEgSWQ9XCJhXCI+PCEtLWluc2lkZS0tPnY8L2E+PC9yPjwhLS1hZnRlci0tPjw/YWZ0ZXIgcD8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbMF0sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlLCJpbmNsdXNpdmUxMENhbm9uaWNhbFdpdGhDb21tZW50c1JlcXVlc3RlZCI6IjxhIElkPVwiYVwiPnY8L2E+IiwiaW5jbHVzaXZlMTBDYW5vbmljYWxXaXRob3V0Q29tbWVudHMiOiI8YSBJZD1cImFcIj52PC9hPiJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R023",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_COMMENTED_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#xpointer(/)",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.DOCUMENT,
                        areCommentsEligible = true,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        canonicalWithComments =
                            """
                            |<?before p?>
                            |<!--before-->
                            |<r><a Id="a"><!--inside-->v</a></r>
                            |<!--after-->
                            |<?after p?>
                            """
                                .trimMargin(),
                        canonicalWithoutComments = XML_REFERENCE_FIXTURE_DOCUMENT_WITHOUT_COMMENTS,
                        hasDocumentPiRequirement = true,
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjMiLCJuYW1lIjoieHBvaW50ZXIgcm9vdCByZXRhaW5zIGNvbW1lbnQgZWxpZ2liaWxpdHkiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8P2JlZm9yZSBwPz48IS0tYmVmb3JlLS0+PHI+PGEgSWQ9XCJhXCI+PCEtLWluc2lkZS0tPnY8L2E+PC9yPjwhLS1hZnRlci0tPjw/YWZ0ZXIgcD8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoLykifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkRPQ1VNRU5UIiwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZSwiZG9jdW1lbnRQaXNJbmNsdWRlZCI6dHJ1ZSwiaW5jbHVzaXZlMTBDYW5vbmljYWxXaXRoQ29tbWVudHNSZXF1ZXN0ZWQiOiI8P2JlZm9yZSBwPz5cbjwhLS1iZWZvcmUtLT5cbjxyPjxhIElkPVwiYVwiPjwhLS1pbnNpZGUtLT52PC9hPjwvcj5cbjwhLS1hZnRlci0tPlxuPD9hZnRlciBwPz4iLCJpbmNsdXNpdmUxMENhbm9uaWNhbFdpdGhvdXRDb21tZW50cyI6Ijw/YmVmb3JlIHA/PlxuPHI+PGEgSWQ9XCJhXCI+djwvYT48L3I+XG48P2FmdGVyIHA/PiJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R024",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_COMMENTED_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#xpointer(id('a'))",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = listOf(0),
                        areCommentsEligible = true,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        canonicalWithComments = """<a Id="a"><!--inside-->v</a>""",
                        canonicalWithoutComments = XML_REFERENCE_FIXTURE_ELEMENT_WITHOUT_COMMENTS,
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjQiLCJuYW1lIjoieHBvaW50ZXIgaWQgc2luZ2xlIHF1b3RlIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPD9iZWZvcmUgcD8+PCEtLWJlZm9yZS0tPjxyPjxhIElkPVwiYVwiPjwhLS1pbnNpZGUtLT52PC9hPjwvcj48IS0tYWZ0ZXItLT48P2FmdGVyIHA/PiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3hwb2ludGVyKGlkKCdhJykpIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJFTEVNRU5UIiwidGFyZ2V0RWxlbWVudFBhdGgiOlswXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZSwiaW5jbHVzaXZlMTBDYW5vbmljYWxXaXRoQ29tbWVudHNSZXF1ZXN0ZWQiOiI8YSBJZD1cImFcIj48IS0taW5zaWRlLS0+djwvYT4iLCJpbmNsdXNpdmUxMENhbm9uaWNhbFdpdGhvdXRDb21tZW50cyI6IjxhIElkPVwiYVwiPnY8L2E+In0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R025",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><Ref URI="#xpointer(id(&quot;a&quot;))"/></r>""",
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = """#xpointer(id("a"))""",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = listOf(0),
                        areCommentsEligible = true,
                    ),
                limits = XmlReferenceTestLimits(),
                operations =
                    XmlReferenceOperations(
                        sourceUriPath = listOf(1),
                        sourceUriNamespace = "",
                        sourceUriLocalName = "URI",
                    ),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjUiLCJuYW1lIjoieHBvaW50ZXIgaWQgWE1MLWVzY2FwZWQgZG91YmxlIHF1b3RlIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHI+PGEgSWQ9XCJhXCIvPjxSZWYgVVJJPVwiI3hwb2ludGVyKGlkKCZxdW90O2EmcXVvdDspKVwiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoaWQoXCJhXCIpKSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbMF0sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCIsInJlZmVyZW5jZUF0dHJpYnV0ZVNvdXJjZSI6eyJlbGVtZW50UGF0aCI6WzFdLCJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJVUkkifSwiYXNzZXJ0aW9uIjoiVGhlIFhNTCBwYXJzZXIgcmVtb3ZlcyAmcXVvdDsgZXhhY3RseSBvbmNlIGJlZm9yZSBVUkkgcHJvY2Vzc2luZy4ifQ==",
            ),
            XmlReferenceVector(
                id = "R026",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_SIMPLE_ID_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#%61",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = emptyList(),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjYiLCJuYW1lIjoiUGVyY2VudCBlbmNvZGVkIHVucmVzZXJ2ZWQgbGV0dGVyIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyU2MSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2V9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R027",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_SIMPLE_ID_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#%2561",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjciLCJuYW1lIjoiRG91YmxlIHBlcmNlbnQgZW5jb2Rpbmcgbm90IGRlY29kZWQgdHdpY2UiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjJTI1NjEifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R028",
                input =
                    XmlReferenceInput(
                        xml = "<r/>",
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.DECODED_FRAGMENT,
                        decodedValue = "a+b",
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(fragment = "a+b"),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjgiLCJuYW1lIjoiTGl0ZXJhbCBwbHVzIG5vdCBmb3JtIHNwYWNlIiwic3RhZ2UiOiJmcmFnbWVudC1kZWNvZGVyIiwieG1sIjoiPHIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJERUNPREVEX0ZSQUdNRU5UIiwidmFsdWUiOiJhK2IifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJmcmFnbWVudCI6ImErYiJ9",
            ),
            XmlReferenceVector(
                id = "R029",
                input =
                    XmlReferenceInput(
                        xml = "<r/>",
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.DECODED_FRAGMENT,
                        decodedValue = "a+b",
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(fragment = "a%2Bb"),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjkiLCJuYW1lIjoiRW5jb2RlZCBwbHVzIG5vdCBmb3JtIHNwYWNlIiwic3RhZ2UiOiJmcmFnbWVudC1kZWNvZGVyIiwieG1sIjoiPHIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJERUNPREVEX0ZSQUdNRU5UIiwidmFsdWUiOiJhK2IifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJmcmFnbWVudCI6ImElMkJiIn0=",
            ),
            XmlReferenceVector(
                id = "R030",
                input =
                    XmlReferenceInput(
                        xml = XML_REFERENCE_FIXTURE_SIMPLE_ID_DOCUMENT,
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "",
                                    localName = "Id",
                                    valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                                ),
                            ),
                        isXmlIdProcessing = true,
                        isReferencePresent = true,
                        uri = "#a%",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMzAiLCJuYW1lIjoiVHJ1bmNhdGVkIHBlcmNlbnQgZXNjYXBlIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2ElIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
        )
}
