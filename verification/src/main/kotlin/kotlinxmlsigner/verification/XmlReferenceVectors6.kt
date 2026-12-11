package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors6 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R051",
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
                        uri = "data:application/xml,%3Cr/%3E",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(hasNoResolverRequirement = true),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTEiLCJuYW1lIjoiRGF0YSByZXNvdXJjZSBuZXZlciByZXNvbHZlZCBpbXBsaWNpdGx5Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiZGF0YTphcHBsaWNhdGlvbi94bWwsJTNDci8lM0UifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IlVOU1VQUE9SVEVEX1JFRkVSRU5DRSIsInJlc29sdmVyQ2FsbHMiOjB9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R052",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><a Id="b"/></r>""",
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
                        uri = "#b",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.LOCATION_MISMATCH,
                    ),
                limits = XmlReferenceTestLimits(),
                operations =
                    XmlReferenceOperations(
                        expectedElementPath = listOf(0),
                        resolvedElementPath = listOf(1),
                    ),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTIiLCJuYW1lIjoiU2FtZS1uYW1lIGRlY295IGZhaWxzIGV4cGVjdGVkIGVsZW1lbnQgYmluZGluZyIsInN0YWdlIjoiYmluZGluZy1wcmVjb25kaXRpb24iLCJ4bWwiOiI8cj48YSBJZD1cImFcIi8+PGEgSWQ9XCJiXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNiIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJMT0NBVElPTl9NSVNNQVRDSCJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCIsImV4cGVjdGVkRWxlbWVudFBhdGgiOlswXSwicmVzb2x2ZWRFbGVtZW50UGF0aCI6WzFdLCJhc3NlcnRpb24iOiJUaGlzIGlzIGEgc2VsZWN0aW9uL2JpbmRpbmcgcHJlY29uZGl0aW9uLCBub3Qgc2lnbmF0dXJlIG9yIHRyYW5zZm9ybSBjb3ZlcmFnZS4ifQ==",
            ),
            XmlReferenceVector(
                id = "R053",
                input =
                    XmlReferenceInput(
                        xml = """<r><Body/><Wrap><a Id="a"/></Wrap></r>""",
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
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.LOCATION_MISMATCH,
                    ),
                limits = XmlReferenceTestLimits(),
                operations =
                    XmlReferenceOperations(
                        expectedElementPath = listOf(0, 0),
                        resolvedElementPath = listOf(1, 0),
                    ),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTMiLCJuYW1lIjoiTW92ZWQgZWxlbWVudCBmYWlscyBleHBlY3RlZCBhbmNlc3RyeSIsInN0YWdlIjoiYmluZGluZy1wcmVjb25kaXRpb24iLCJ4bWwiOiI8cj48Qm9keS8+PFdyYXA+PGEgSWQ9XCJhXCIvPjwvV3JhcD48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiTE9DQVRJT05fTUlTTUFUQ0gifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJleHBlY3RlZEVsZW1lbnRQYXRoIjpbMCwwXSwicmVzb2x2ZWRFbGVtZW50UGF0aCI6WzEsMF19",
            ),
            XmlReferenceVector(
                id = "R054",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id="a"><b Id="b"/></r>""",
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
                        uri = "#b",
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
                        idMappings = mapOf("a" to emptyList(), "b" to listOf(0)),
                        hasSourceOnlyIndexRequirement = true,
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTQiLCJuYW1lIjoiQzE0TiBpbmhlcml0ZWQgeG1sOmlkIGlzIG5ldmVyIHJlaW5kZXhlZCIsInN0YWdlIjoic2VyaWFsaXphdGlvbi1ib3VuZGFyeSIsInhtbCI6IjxyIHhtbDppZD1cImFcIj48YiBJZD1cImJcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2IifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6WzBdLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZSwiaW5kZXhNYXBwaW5ncyI6eyJhIjpbXSwiYiI6WzBdfSwiaW5kZXhNdXN0UmVtYWluU291cmNlT25seSI6dHJ1ZX0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIiwiYXNzZXJ0aW9uIjoiSW5jbHVzaXZlMS4wIHNlcmlhbGl6YXRpb24gYXBleCBtYXkgaW5oZXJpdCB4bWw6aWQ9YTsgaXQgbXVzdCBuZXZlciBjcmVhdGUgYSBzb3VyY2UtSUQgY2xhaW0gZm9yIGIuIn0=",
            ),
            XmlReferenceVector(
                id = "R055",
                input =
                    XmlReferenceInput(
                        xml = """<r xmlns:p="urn:p"><p:a Id="a"/></r>""",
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
                        elementNamespace = "urn:p",
                        elementLocalName = "a",
                        namespaces = mapOf("p" to "urn:p"),
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTUiLCJuYW1lIjoiU2VsZWN0ZWQgdGFyZ2V0IHJldGFpbnMgYW5jZXN0b3IgbmFtZXNwYWNlIGNvbnRleHQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ciB4bWxuczpwPVwidXJuOnBcIj48cDphIElkPVwiYVwiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbMF0sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlLCJleHBhbmRlZEVsZW1lbnQiOnsibmFtZXNwYWNlVXJpIjoidXJuOnAiLCJsb2NhbE5hbWUiOiJhIn0sImluU2NvcGVOYW1lc3BhY2VzIjp7InAiOiJ1cm46cCJ9fSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R056",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>""",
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
                        uri = "#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = emptyList(),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(maxUriUtf8Bytes = 32),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTYiLCJuYW1lIjoiRXhhY3QgcmF3IFVSSSBVVEY4IGJ1ZGdldDMyIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJsaW1pdHMiOnsibWF4VXJpVXRmOEJ5dGVzIjozMn19",
            ),
            XmlReferenceVector(
                id = "R057",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/>""",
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
                        uri = "#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.REFERENCE_LIMIT,
                    ),
                limits = XmlReferenceTestLimits(maxUriUtf8Bytes = 32),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTciLCJuYW1lIjoiUmF3IFVSSSBVVEY4IGJ1ZGdldDMzIHJlamVjdGVkIGJlZm9yZSBtYXBwaW5nIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiUkVGRVJFTkNFX0xJTUlUIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIiwibGltaXRzIjp7Im1heFVyaVV0ZjhCeXRlcyI6MzJ9fQ==",
            ),
            XmlReferenceVector(
                id = "R058",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="𐀀𐀀𐀀𐀀"/>""",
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
                        uri = "#%F0%90%80%80%F0%90%80%80%F0%90%80%80%F0%90%80%80",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = emptyList(),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(maxIdValueUtf8Bytes = 16),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTgiLCJuYW1lIjoiRXhhY3Qgbm9ybWFsaXplZCBJRCBVVEY4IGJ1ZGdldDE2Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCLwkICA8JCAgPCQgIDwkICAXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyVGMCU5MCU4MCU4MCVGMCU5MCU4MCU4MCVGMCU5MCU4MCU4MCVGMCU5MCU4MCU4MCJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2V9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCIsImxpbWl0cyI6eyJtYXhJZFZhbHVlVXRmOEJ5dGVzIjoxNn19",
            ),
            XmlReferenceVector(
                id = "R059",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="𐀀𐀀𐀀𐀀a"/>""",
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
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.ID_LIMIT,
                    ),
                limits = XmlReferenceTestLimits(maxIdValueUtf8Bytes = 16),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNTkiLCJuYW1lIjoiTm9ybWFsaXplZCBJRCBVVEY4IGJ1ZGdldDE3IHJlamVjdGVkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCLwkICA8JCAgPCQgIDwkICAYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiSURfTElNSVQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJsaW1pdHMiOnsibWF4SWRWYWx1ZVV0ZjhCeXRlcyI6MTZ9fQ==",
            ),
            XmlReferenceVector(
                id = "R060",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><b Id="b"/><c Id="c"/></r>""",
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
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.ID_LIMIT,
                    ),
                limits = XmlReferenceTestLimits(maxIdClaims = 2),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjAiLCJuYW1lIjoiV2hvbGUtZG9jdW1lbnQgY2xhaW0gY291bnQgbGltaXQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8cj48YSBJZD1cImFcIi8+PGIgSWQ9XCJiXCIvPjxjIElkPVwiY1wiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiSURfTElNSVQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJsaW1pdHMiOnsibWF4SWRDbGFpbXMiOjJ9fQ==",
            ),
        )
}
