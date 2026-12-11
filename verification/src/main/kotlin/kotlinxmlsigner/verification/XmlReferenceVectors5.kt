package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors5 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R041",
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
                        isReferencePresent = false,
                        uri = null,
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.MISSING_REFERENCE_CONTEXT,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNDEiLCJuYW1lIjoiTWlzc2luZyBVUkkgcmVxdWlyZXMgYXBwbGljYXRpb24gY29udGV4dCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIElkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50IjpmYWxzZX0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNSVNTSU5HX1JFRkVSRU5DRV9DT05URVhUIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R042",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/></r>""",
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
                        uri = "#xpointer(//a)",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNDIiLCJuYW1lIjoiQXJiaXRyYXJ5IFhQYXRoIG5vdCBzdXBwb3J0ZWQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8cj48YSBJZD1cImFcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3hwb2ludGVyKC8vYSkifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IlVOU1VQUE9SVEVEX1JFRkVSRU5DRSJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R043",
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
                        uri = "#element(a)",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNDMiLCJuYW1lIjoiT3RoZXIgWFBvaW50ZXIgc2NoZW1lIG5vdCBzdXBwb3J0ZWQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjZWxlbWVudChhKSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R044",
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
                        uri = "#xpointer(id('a')) xpointer(/)",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNDQiLCJuYW1lIjoiTXVsdGlwbGUgcG9pbnRlciBwYXJ0cyBub3Qgc3VwcG9ydGVkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3hwb2ludGVyKGlkKCdhJykpIHhwb2ludGVyKC8pIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R045",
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
                        uri = "#xpointer(id('a))",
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
                    "eyJpZCI6IlIwNDUiLCJuYW1lIjoiVW5tYXRjaGVkIFhQb2ludGVyIHF1b3RlIG1hbGZvcm1lZCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIElkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiN4cG9pbnRlcihpZCgnYSkpIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R046",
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
                        uri = "#xpointer( id ( 'a' ) )",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = emptyList(),
                        areCommentsEligible = true,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNDYiLCJuYW1lIjoiQWxsb3dlZCBYTUwgd2hpdGVzcGFjZSB3aXRoaW4gWFBhdGggdG9rZW5zIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3hwb2ludGVyKCBpZCAoICdhJyApICkifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOnRydWV9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R047",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:base="https://example.invalid/base/" Id="a"/>""",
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
                        uri = "https://example.invalid/data#a",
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
                    "eyJpZCI6IlIwNDciLCJuYW1lIjoiSFRUUCBuZXZlciByZXNvbHZlZCBpbXBsaWNpdGx5Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmJhc2U9XCJodHRwczovL2V4YW1wbGUuaW52YWxpZC9iYXNlL1wiIElkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6Imh0dHBzOi8vZXhhbXBsZS5pbnZhbGlkL2RhdGEjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIiwicmVzb2x2ZXJDYWxscyI6MH0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R048",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:base="https://example.invalid/base/" Id="a"/>""",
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
                        uri = "data.xml#a",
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
                    "eyJpZCI6IlIwNDgiLCJuYW1lIjoiUmVsYXRpdmUgcmVzb3VyY2UgbmV2ZXIgcmVzb2x2ZWQgaW1wbGljaXRseSIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIHhtbDpiYXNlPVwiaHR0cHM6Ly9leGFtcGxlLmludmFsaWQvYmFzZS9cIiBJZD1cImFcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiJkYXRhLnhtbCNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UiLCJyZXNvbHZlckNhbGxzIjowfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R049",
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
                        uri = "file:///untrusted.xml#a",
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
                    "eyJpZCI6IlIwNDkiLCJuYW1lIjoiRmlsZSByZXNvdXJjZSBuZXZlciByZXNvbHZlZCBpbXBsaWNpdGx5Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiZmlsZTovLy91bnRydXN0ZWQueG1sI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IlVOU1VQUE9SVEVEX1JFRkVSRU5DRSIsInJlc29sdmVyQ2FsbHMiOjB9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R050",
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
                        uri = "content://untrusted/item",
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
                    "eyJpZCI6IlIwNTAiLCJuYW1lIjoiQ29udGVudCByZXNvdXJjZSBuZXZlciByZXNvbHZlZCBpbXBsaWNpdGx5Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiY29udGVudDovL3VudHJ1c3RlZC9pdGVtIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UiLCJyZXNvbHZlckNhbGxzIjowfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
        )
}
