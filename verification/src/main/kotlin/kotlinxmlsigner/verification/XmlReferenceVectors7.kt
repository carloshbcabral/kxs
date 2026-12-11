package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy

internal object XmlReferenceVectors7 {
    val values: List<XmlReferenceVector> =
        listOf(
            XmlReferenceVector(
                id = "R061",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><b Id="b"/></r>""",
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
                        outcome = XmlReferenceOutcome.CANCELLED,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjEiLCJuYW1lIjoiQ2FuY2VsbGF0aW9uIGR1cmluZyByZWFsIHdob2xlLWRvY3VtZW50IGluZGV4aW5nIiwic3RhZ2UiOiJjYW5jZWxsYXRpb24iLCJ4bWwiOiI8cj48YSBJZD1cImFcIi8+PGIgSWQ9XCJiXCIvPjwvcj4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJDQU5DRUxMRUQiLCJub1BhcnRpYWxTbmFwc2hvdCI6dHJ1ZX0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIiwidHJpZ2dlciI6IkNhbmNlbCBvcGVyYXRpb24gSm9iIGZyb20gY2hlY2twb2ludCBkdXJpbmcgaW5kZXhpbmcsIGFmdGVyIG9uZSByZWNvZ25pemVkIGNsYWltIGhhcyBiZWVuIHByb2Nlc3NlZDsgcHJvdmUgY2FsbGJhY2sgZXhlY3V0ZWQuIn0=",
            ),
            XmlReferenceVector(
                id = "R062",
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
                        outcome = XmlReferenceOutcome.ISOLATED_CONCURRENT_SELECTIONS,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(concurrency = 2),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjIiLCJuYW1lIjoiQ29uY3VycmVudCBvcGVyYXRpb25zIGtlZXAgb3duZXIgaWRlbnRpdGllcyBkaXN0aW5jdCIsInN0YWdlIjoiY29uY3VycmVuY3kiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiSVNPTEFURURfQ09OQ1VSUkVOVF9TRUxFQ1RJT05TIiwibm9Dcm9zc09wZXJhdGlvbktleXMiOnRydWV9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCIsIm9wZXJhdGlvbnMiOjJ9",
            ),
            XmlReferenceVector(
                id = "R063",
                input =
                    XmlReferenceInput(
                        xml = """<r Id="aaaaaaaaaa"/>""",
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
                        uri = "#%61%61%61%61%61%61%61%61%61%61",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.CANCELLED,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjMiLCJuYW1lIjoiQ2FuY2VsbGF0aW9uIGR1cmluZyBhY3R1YWwgcGVyY2VudCBkZWNvZGluZyIsInN0YWdlIjoiY2FuY2VsbGF0aW9uIiwieG1sIjoiPHIgSWQ9XCJhYWFhYWFhYWFhXCIvPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiIyU2MSU2MSU2MSU2MSU2MSU2MSU2MSU2MSU2MSU2MSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiQ0FOQ0VMTEVEIiwibm9QYXJ0aWFsU2VsZWN0aW9uIjp0cnVlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQiLCJ0cmlnZ2VyIjoiQ2FuY2VsIG9wZXJhdGlvbiBKb2IgZnJvbSBwZXJjZW50LWRlY29kZXIgY2hlY2twb2ludCBhZnRlciBhdCBsZWFzdCBvbmUgdHJpcGxldCB3YXMgY29uc3VtZWQuIn0=",
            ),
            XmlReferenceVector(
                id = "R064",
                input =
                    XmlReferenceInput(
                        xml = """<r secret="DO_NOT_ECHO_XML"/>""",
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
                        uri = "#DO_NOT_ECHO_URI%G1",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.REJECT,
                        reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks =
                    XmlReferenceChecks(
                        redactedValues = listOf("DO_NOT_ECHO_XML", "DO_NOT_ECHO_URI"),
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjQiLCJuYW1lIjoiUmVqZWN0aW9uIHJlZGFjdHMgc3VwcGxpZWQgVVJJL1hNTCBhbmQgbmF0aXZlIGNhdXNlcyIsInN0YWdlIjoiZGlhZ25vc3RpY3MiLCJ4bWwiOiI8ciBzZWNyZXQ9XCJET19OT1RfRUNIT19YTUxcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjRE9fTk9UX0VDSE9fVVJJJUcxIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIiwibm9MZWFrZWRWYWx1ZXMiOlsiRE9fTk9UX0VDSE9fWE1MIiwiRE9fTk9UX0VDSE9fVVJJIl0sIm5vQ2F1c2VPclN1cHByZXNzZWRQYXlsb2FkIjp0cnVlfSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R065",
                input =
                    XmlReferenceInput(
                        xml = """<r><a Id="a"/><b Id="b"/></r>""",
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
                        uri = "#xpointer(id('a b'))",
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
                    "eyJpZCI6IlIwNjUiLCJuYW1lIjoiTXVsdGlwbGUgaWQoKSBhcmd1bWVudHMgdmlhIHNwYWNlLXNlcGFyYXRlZCBJRCBsaXN0IHVuc3VwcG9ydGVkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHI+PGEgSWQ9XCJhXCIvPjxiIElkPVwiYlwiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoaWQoJ2EgYicpKSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIn0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R066",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:base="https://example.invalid/elsewhere"><a Id="a"/></r>""",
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
                checks = XmlReferenceChecks(hasNoResolverRequirement = true),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjYiLCJuYW1lIjoieG1sOmJhc2UgbmV2ZXIgY2hhbmdlcyBhIGZyYWdtZW50LW9ubHkgdGFyZ2V0Iiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmJhc2U9XCJodHRwczovL2V4YW1wbGUuaW52YWxpZC9lbHNld2hlcmVcIj48YSBJZD1cImFcIi8+PC9yPiIsInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EifSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IkVMRU1FTlQiLCJ0YXJnZXRFbGVtZW50UGF0aCI6WzBdLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZSwicmVzb2x2ZXJDYWxscyI6MH0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceVector(
                id = "R067",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id=" &#x9;a&#xA; "/>""",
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
                        reason = XmlReferenceRejection.INVALID_ID,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(parsedXmlId = " \ta\n ", collapsedXmlId = "\ta\n"),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjciLCJuYW1lIjoiQ2hhcmFjdGVyLXJlZmVyZW5jZSBUQUIvTEYgcmVtYWluIGludmFsaWQgaW4geG1sOmlkIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmlkPVwiICYjeDk7YSYjeEE7IFwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJJTlZBTElEX0lEIiwicGFyc2VkWG1sSWQiOiIgXHRhXG4gIiwiYWZ0ZXJBZGRpdGlvbmFsSWROb3JtYWxpemF0aW9uIjoiXHRhXG4ifSwic3RhdHVzIjoiUExBTk5FRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceVector(
                id = "R068",
                input =
                    XmlReferenceInput(
                        xml =
                            """
                            |<r xml:id=" 	a
                            | "/>
                            """
                                .trimMargin(),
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
                        snapshotCanonical = """<r xml:id="a"></r>""",
                    ),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjgiLCJuYW1lIjoiTGl0ZXJhbCBUQUIgYW5kIExGIG5vcm1hbGl6ZSB0aHJvdWdoIFhNTCBwYXJzZXIgYmVmb3JlIHhtbDppZCIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyIHhtbDppZD1cIiBcdGFcbiBcIi8+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjYSJ9LCJleHBlY3RlZCI6eyJvdXRjb21lIjoiRUxFTUVOVCIsInRhcmdldEVsZW1lbnRQYXRoIjpbXSwiY29tbWVudHNFbGlnaWJsZSI6ZmFsc2UsIm5vcm1hbGl6ZWRYbWxJZCI6ImEiLCJub3JtYWxpemVkU25hcHNob3RDYW5vbmljYWxYbWwiOiI8ciB4bWw6aWQ9XCJhXCI+PC9yPiJ9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R069",
                input =
                    XmlReferenceInput(
                        xml = """<r xml:id="a"/>""",
                        registrations =
                            listOf(
                                XmlIdRegistration(
                                    namespaceUri = "http://www.w3.org/XML/1998/namespace",
                                    localName = "id",
                                    valuePolicy = XmlIdValuePolicy.XML_ID,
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
                checks = XmlReferenceChecks(claims = 1),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNjkiLCJuYW1lIjoiQXV0b21hdGljIGFuZCBleHBsaWNpdCB4bWw6aWQgcmVnaXN0cmF0aW9uIHByb2R1Y2Ugb25lIHBoeXNpY2FsIGNsYWltIiwic3RhZ2UiOiJzbmFwc2hvdC1hbmQtcmVmZXJlbmNlIiwieG1sIjoiPHIgeG1sOmlkPVwiYVwiLz4iLCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiJodHRwOi8vd3d3LnczLm9yZy9YTUwvMTk5OC9uYW1lc3BhY2UiLCJsb2NhbE5hbWUiOiJpZCIsInZhbHVlUG9saWN5IjoiWE1MX0lEIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsInJlZmVyZW5jZSI6eyJwcmVzZW50Ijp0cnVlLCJ2YWx1ZSI6IiNhIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJFTEVNRU5UIiwidGFyZ2V0RWxlbWVudFBhdGgiOltdLCJjb21tZW50c0VsaWdpYmxlIjpmYWxzZSwiaWRDbGFpbXMiOjF9LCJzdGF0dXMiOiJQTEFOTkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceVector(
                id = "R070",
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
                        uri = "#xpointer(id(%22a%22))",
                    ),
                expected =
                    XmlReferenceExpected(
                        outcome = XmlReferenceOutcome.ELEMENT,
                        elementPath = listOf(0),
                        areCommentsEligible = true,
                    ),
                limits = XmlReferenceTestLimits(),
                operations = XmlReferenceOperations(),
                checks = XmlReferenceChecks(),
                sourceJsonBase64 =
                    "eyJpZCI6IlIwNzAiLCJuYW1lIjoiUGVyY2VudC1lbmNvZGVkIGRvdWJsZSBxdW90ZSBkZWxpbWl0ZXIgYWNjZXB0ZWQgb25jZSIsInN0YWdlIjoic25hcHNob3QtYW5kLXJlZmVyZW5jZSIsInhtbCI6IjxyPjxhIElkPVwiYVwiLz48L3I+IiwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJyZWZlcmVuY2UiOnsicHJlc2VudCI6dHJ1ZSwidmFsdWUiOiIjeHBvaW50ZXIoaWQoJTIyYSUyMikpIn0sImV4cGVjdGVkIjp7Im91dGNvbWUiOiJFTEVNRU5UIiwidGFyZ2V0RWxlbWVudFBhdGgiOlswXSwiY29tbWVudHNFbGlnaWJsZSI6dHJ1ZX0sInN0YXR1cyI6IlBMQU5ORURfTk9UX0VYRUNVVEVEIn0=",
            ),
        )
}
