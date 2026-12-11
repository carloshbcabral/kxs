package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors4 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R031",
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
                        uri = "#a%G1",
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
                    "eyJpZCI6IlIwMzEiLCJuYW1lIjoiTm9uLWhleCBwZXJjZW50IGVzY2FwZSIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIElkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhJUcxIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R032",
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
                        uri = "#%C0%AF",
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
                    "eyJpZCI6IlIwMzIiLCJuYW1lIjoiT3ZlcmxvbmcgVVRGOCByZWplY3RlZCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiMlQzAlQUYifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R033",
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
                        uri = "#%ED%A0%80",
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
                    "eyJpZCI6IlIwMzMiLCJuYW1lIjoiVVRGOCBzdXJyb2dhdGUgcmVqZWN0ZWQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ci8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjJUVEJUEwJTgwIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R034",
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
                        uri = "#%F4%90%80%80",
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
                    "eyJpZCI6IlIwMzQiLCJuYW1lIjoiVVRGOCB2YWx1ZSBhYm92ZSBVMTBGRkZGIHJlamVjdGVkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyVGNCU5MCU4MCU4MCJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiTUFMRk9STUVEX1JFRkVSRU5DRSJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R035",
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
                        uri = "#%E2%82",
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
                    "eyJpZCI6IlIwMzUiLCJuYW1lIjoiVHJ1bmNhdGVkIFVURjggcmVqZWN0ZWQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ci8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjJUUyJTgyIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R036",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="é"/><a Id="é"/></r>""",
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
                        uri = "#%C3%A9",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = listOf(0),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations =
                    XmlReferenceOperations(
                        aliases =
                            listOf(
                                XmlReferenceAlias(
                                    uri = "#e%CC%81",
                                    elementPath = listOf(1),
                                    areCommentsEligible = false,
                                ),
                            ),
                    ),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMzYiLCJuYW1lIjoiTkZDIGlzIG5vdCBJRCBub3JtYWxpemF0aW9uIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHI+PGEgSWQ9XCLDqVwiLz48YSBJZD1cImXMgVwiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjJUMzJUE5In0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJFTEVNRU5UIiwidGFyZ2V0RWxlbWVudFBhdGgiOlswXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2V9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCIsImFkZGl0aW9uYWxSZWZlcmVuY2VzIjpbeyJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjZSVDQyU4MSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbMV0sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfX1dLCJhc3NlcnRpb24iOiJCb3RoIGV4YWN0IFVuaWNvZGUgdmFsdWVzIHJlbWFpbiBkaXN0aW5jdCBpbmRleCBrZXlzLiJ9",
            ),
            XmlReferenceVector(
                id = "R037",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="a"><ref URI=" &#x9;#a&#xD;&#xA; "/></r>""",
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
                        uri = " \t#a\r\n ",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = emptyList(),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(sourceUriPath = listOf(0)),
                checks = XmlReferenceChecks(mappedUri = "#a", parsedSourceUri = " \t#a\r\n "),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMzciLCJuYW1lIjoiYW55VVJJIFhNTCB3aGl0ZXNwYWNlIGNvbGxhcHNlIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCI+PHJlZiBVUkk9XCIgJiN4OTsjYSYjeEQ7JiN4QTsgXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiBcdCNhXHJcbiAifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlLCJtYXBwZWRVcmkiOiIjYSIsInNvdXJjZVVyaUF0dHJpYnV0ZU11c3RSZW1haW5MZXhpY2FsIjp0cnVlLCJwYXJzZWRTb3VyY2VVcmlBdHRyaWJ1dGUiOiIgXHQjYVxyXG4gIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIiwicmVmZXJlbmNlU291cmNlRWxlbWVudFBhdGgiOlswXX0=",
            ),
            XmlReferenceVector(
                id = "R038",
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
                        uri = " \t\r\n ",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.DOCUMENT,
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(mappedUri = ""),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMzgiLCJuYW1lIjoiUHJlc2VudCB3aGl0ZXNwYWNlLW9ubHkgVVJJIG1hcHMgdG8gZW1wdHkiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8P2JlZm9yZSBwPz48IS0tYmVmb3JlLS0+PHI+PGEgSWQ9XCJhXCI+PCEtLWluc2lkZS0tPnY8L2E+PC9yPjwhLS1hZnRlci0tPjw/YWZ0ZXIgcD8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIgXHRcclxuICJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRE9DVU1FTlQiLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZSwibWFwcGVkVXJpIjoiIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R039",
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
                        uri = "#%20a%20",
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
                    "eyJpZCI6IlIwMzkiLCJuYW1lIjoiUGVyY2VudCB3aGl0ZXNwYWNlIGlzIG5vdCB0cmltbWVkIGFnYWluIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyUyMGElMjAifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R040",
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
                        uri = "#",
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
                    "eyJpZCI6IlIwNDAiLCJuYW1lIjoiSGFzaCBhbG9uZSBpcyBub3QgZW1wdHkgVVJJIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiTUFMRk9STUVEX1JFRkVSRU5DRSJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
        )
}
