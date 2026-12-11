package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors1 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R001",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><!--inside--><b Id="b"/></r>""",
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
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDEiLCJuYW1lIjoiUmVnaXN0ZXJlZCBleGFjdCBJRCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyPjxhIElkPVwiYVwiLz48IS0taW5zaWRlLS0+PGIgSWQ9XCJiXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJFTEVNRU5UIiwidGFyZ2V0RWxlbWVudFBhdGgiOlswXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2V9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R002",
                input =
                    XmlReferenceInput(
                        xml = "<r><a/><a/></r>",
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
                        outcome = XmlReferenceOutcome.IDENTITY_DISTINCT,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDIiLCJuYW1lIjoiRGlzdGluY3QgaWRlbnRpY2FsIHNpYmxpbmcgbm9kZXMiLCJzdGFnZSI6ImlkZW50aXR5IiwieG1sIjoiPHI+PGEvPjxhLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IklERU5USVRZX0RJU1RJTkNUIiwicGF0aHMiOltbMF0sWzFdXX0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIiwiY29uc3RydWN0aW9uIjoiQWxzbyBjb25zdHJ1Y3QgdHdvIGRpc3RpbmN0IFhtbEVsZW1lbnQgY29waWVzIHNoYXJpbmcgdGhlIHNhbWUgWG1sTmFtZS9hdHRyaWJ1dGUvY2hpbGRyZW4gb2JqZWN0cyBzbyBkYXRhLWNsYXNzIGVxdWFsaXR5IGlzIHRydWU7IG5vZGUga2V5cyBtdXN0IHJlbWFpbiBkaXN0aW5jdC4ifQ==",
            ),
            XmlReferenceVector(
                id = "R003",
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
                        uri = "#a",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.FOREIGN_SNAPSHOT,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDMiLCJuYW1lIjoiRm9yZWlnbiBzbmFwc2hvdCBrZXkiLCJzdGFnZSI6ImlkZW50aXR5IiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IkZPUkVJR05fU05BUFNIT1QifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJjb25zdHJ1Y3Rpb24iOiJQYXJzZSBpZGVudGljYWwgWE1MIHR3aWNlOyB1c2UgdGhlIGZpcnN0IG9wZXJhdGlvbiBrZXkgYWdhaW5zdCB0aGUgc2Vjb25kIHNuYXBzaG90LiJ9",
            ),
            XmlReferenceVector(
                id = "R004",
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
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDQiLCJuYW1lIjoiQnVpbGRlciBpbnB1dHMgY2Fubm90IG11dGF0ZSBzbmFwc2hvdCIsInN0YWdlIjoib3duZXJzaGlwIiwieG1sIjoiPHIgSWQ9XCJhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJjb25zdHJ1Y3Rpb24iOiJGcmVlemUgYW4gb3duZWQgaW50ZXJuYWwgYnVpbGRlciBmaXh0dXJlOyBtdXRhdGUgb3JpZ2luYWwgYnVpbGRlciBjb2xsZWN0aW9ucyBhZnRlcndhcmQ7IHNvdXJjZSBhbmQgc2VsZWN0aW9uIG11c3QgYmUgdW5jaGFuZ2VkLiJ9",
            ),
            XmlReferenceVector(
                id = "R005",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><b Id="a"/></r>""",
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
                    "eyJpZCI6IlIwMDUiLCJuYW1lIjoiU2libGluZyBkdXBsaWNhdGUgSUQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8cj48YSBJZD1cImFcIi8+PGIgSWQ9XCJhXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJEVVBMSUNBVEVfSUQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R006",
                input =
                    XmlReferenceInput(
                        xml =
                            """<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><a Id="a"/><ds:Object><b Id="a"/></ds:Object></r>""",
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
                    "eyJpZCI6IlIwMDYiLCJuYW1lIjoiRHVwbGljYXRlIG91dHNpZGUgc2VsZWN0ZWQgc3VidHJlZSIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIHhtbG5zOmRzPVwiaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnI1wiPjxhIElkPVwiYVwiLz48ZHM6T2JqZWN0PjxiIElkPVwiYVwiLz48L2RzOk9iamVjdD48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiRFVQTElDQVRFX0lEIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R007",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="a" xml:id="b"/>""",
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
                operations =
                    XmlReferenceOperations(
                        aliases =
                            listOf(
                                XmlReferenceAlias(
                                    uri = "#b",
                                    elementPath = emptyList(),
                                    areCommentsEligible = false,
                                ),
                            ),
                    ),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDciLCJuYW1lIjoiRGlzdGluY3QgYWxpYXNlcyBvbiBzYW1lIGVsZW1lbnQiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8ciBJZD1cImFcIiB4bWw6aWQ9XCJiXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJhZGRpdGlvbmFsUmVmZXJlbmNlcyI6W3sicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2IifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6W10sImNvbW1lbnRzRWxpZ2libGUiOmZhbHNlfX1dLCJhc3NlcnRpb24iOiJCb3RoIHJlZmVyZW5jZXMgaGF2ZSB0aGUgaWRlbnRpY2FsIHNhbWUtc25hcHNob3QgZWxlbWVudCBrZXkuIn0=",
            ),
            XmlReferenceVector(
                id = "R008",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="a" xml:id="a"/>""",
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
                    "eyJpZCI6IlIwMDgiLCJuYW1lIjoiRHVwbGljYXRlIGFsaWFzZXMgb24gc2FtZSBlbGVtZW50Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgSWQ9XCJhXCIgeG1sOmlkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJEVVBMSUNBVEVfSUQifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R009",
                input =
                    XmlReferenceInput(
                        xml = """<r><a other="a"/><b other="a"/></r>""",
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
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMDkiLCJuYW1lIjoiVW5yZWdpc3RlcmVkIGR1cGxpY2F0ZXMgYXJlIG9yZGluYXJ5IGRhdGEiLCJzdGFnZSI6InNuYXBzaG90LWFuZC1yZWZlcmVuY2UiLCJ4bWwiOiI8cj48YSBvdGhlcj1cImFcIi8+PGIgb3RoZXI9XCJhXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRE9DVU1FTlQiLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZX0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R010",
                input =
                    XmlReferenceInput(
                        xml = """<r xmlns:x="urn:x"><a x:Id="a"/></r>""",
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
                        reason = XmlReferenceRejection.UNRESOLVED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwMTAiLCJuYW1lIjoiU2FtZSBsb2NhbCBuYW1lIGluIGZvcmVpZ24gbmFtZXNwYWNlIG5vdCByZWNvZ25pemVkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sbnM6eD1cInVybjp4XCI+PGEgeDpJZD1cImFcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6IlVOUkVTT0xWRURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
        )
}
