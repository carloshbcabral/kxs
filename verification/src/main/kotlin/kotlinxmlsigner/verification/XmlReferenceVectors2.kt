package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors2 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R011",
                input =
                    XmlReferenceInput(
                        xml = """<r xmlns:p="urn:ids"><a p:key="a"/></r>""",
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "urn:ids",
                                    localName = "key",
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
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTEiLCJuYW1lIjoiUmVnaXN0ZXJlZCBleHBhbmRlZCBuYW1lIGlnbm9yZXMgcHJlZml4IHNwZWxsaW5nIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sbnM6cD1cInVybjppZHNcIj48YSBwOmtleT1cImFcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6InVybjppZHMiLCJsb2NhbE5hbWUiOiJrZXkiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbMF0sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R012",
                input =
                    XmlReferenceInput(
                        xml = """<r Id=""/>""",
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
                        reason = XmlReferenceRejection.INVALID_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTIiLCJuYW1lIjoiUmVnaXN0ZXJlZCBlbXB0eSBJRCBpbnZhbGlkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IklOVkFMSURfSUQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R013",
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
                        uri = "#missing",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.UNRESOLVED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTMiLCJuYW1lIjoiTWlzc2luZyBJRCBkb2VzIG5vdCBzZWxlY3Qgcm9vdCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIElkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNtaXNzaW5nIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlJFU09MVkVEX1JFRkVSRU5DRSJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R014",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="𐀀"/>""",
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
                        uri = "#𐀀",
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
                    "eyJpZCI6IlIwMTQiLCJuYW1lIjoiU3VwcGxlbWVudGFyeSBOQ05hbWUgcmF3IGZyYWdtZW50Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCLwkICAXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI/CQgIAifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R015",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="𐀀"/>""",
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
                        uri = "#%F0%90%80%80",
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
                    "eyJpZCI6IlIwMTUiLCJuYW1lIjoiU3VwcGxlbWVudGFyeSBOQ05hbWUgcGVyY2VudCBVVEY4Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCLwkICAXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyVGMCU5MCU4MCU4MCJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2V9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R016",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="a:b"/>""",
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
                        reason = XmlReferenceRejection.INVALID_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTYiLCJuYW1lIjoiQ29sb24gaW52YWxpZCB1bmRlciBleGFjdCBOQ05hbWUgcG9saWN5Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhOmJcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IklOVkFMSURfSUQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R017",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id="  a  "/>""",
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
                        elementPath = emptyList(),
                        areCommentsEligible = false,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        normalizedXmlId = "a",
                        genericCanonical = """<r xml:id="  a  "></r>""",
                        snapshotCanonical = """<r xml:id="a"></r>""",
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTciLCJuYW1lIjoieG1sOmlkIFUrMDAyMCBjb2xsYXBzZSB1cGRhdGVzIHNvdXJjZSBpbmZvc2V0Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmlkPVwiICBhICBcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2UsIm5vcm1hbGl6ZWRYbWxJZCI6ImEiLCJnZW5lcmljQ2Fub25pY2FsaXplck11c3RSZW1haW5VbmNoYW5nZWQiOnRydWUsIm5vcm1hbGl6ZWRTbmFwc2hvdENhbm9uaWNhbFhtbCI6IjxyIHhtbDppZD1cImFcIj48L3I+IiwiZ2VuZXJpY0Nhbm9uaWNhbGl6ZXJYbWwiOiI8ciB4bWw6aWQ9XCIgIGEgIFwiPjwvcj4ifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R018",
                input =
                    XmlReferenceInput(
                        xml = """<r><a xml:id=" a "/><b xml:id="a"/></r>""",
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
                        reason = XmlReferenceRejection.DUPLICATE_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTgiLCJuYW1lIjoiTm9ybWFsaXplZCB4bWw6aWQgY29sbGlzaW9uIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHI+PGEgeG1sOmlkPVwiIGEgXCIvPjxiIHhtbDppZD1cImFcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IkRVUExJQ0FURV9JRCJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R019",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id=" &#x9; "/>""",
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
                        reason = XmlReferenceRejection.INVALID_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTkiLCJuYW1lIjoiV2hpdGVzcGFjZS1vbmx5IHhtbDppZCBpbnZhbGlkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmlkPVwiICYjeDk7IFwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiSU5WQUxJRF9JRCJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R020",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id="a:b"/>""",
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
                        reason = XmlReferenceRejection.INVALID_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMjAiLCJuYW1lIjoieG1sOmlkIGNvbG9uIGludmFsaWQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ciB4bWw6aWQ9XCJhOmJcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IklOVkFMSURfSUQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
        )
}
