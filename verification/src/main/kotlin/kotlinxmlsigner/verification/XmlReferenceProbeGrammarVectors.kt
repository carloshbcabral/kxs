package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceRejection

internal const val XML_REFERENCE_GRAMMAR_MATRIX: String = "xml-reference-grammar-v1"
internal const val XML_REFERENCE_GRAMMAR_SHA256: String =
    "a9a3490797cbeebdd4b2497991b8f3e6c979246d646154530fbc82693685ef15"
internal const val XML_REFERENCE_GRAMMAR_COUNT: Int = 12

internal data class XmlReferenceGrammarVector(
    val id: String,
    val uri: String,
    val reason: XmlReferenceRejection,
    val sourceJsonBase64: String,
)

internal object XmlReferenceProbeGrammarVectors {
    fun all(): List<XmlReferenceGrammarVector> = first() + second()

    private fun first(): List<XmlReferenceGrammarVector> =
        listOf(
            XmlReferenceGrammarVector(
                id = "G001",
                uri = "#a)",
                reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDEiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2EpIn0sInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiVW5tYXRjaGVkIGNsb3NpbmcgZGVsaW1pdGVyIGlzIG5vdCBhIHNob3J0aGFuZCBOQ05hbWUiLCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceGrammarVector(
                id = "G002",
                uri = "#element(a",
                reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDIiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2VsZW1lbnQoYSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInJhdGlvbmFsZSI6IlVuY2xvc2VkIHBvaW50ZXIgcGFydCIsInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceGrammarVector(
                id = "G003",
                uri = "#element(a)",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDMiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2VsZW1lbnQoYSkifSwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIn0sInJhdGlvbmFsZSI6IkJhbGFuY2VkIHVuaW1wbGVtZW50ZWQgc2NoZW1lIiwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceGrammarVector(
                id = "G004",
                uri = "#unknown(a(b))",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDQiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYShiKSkifSwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIn0sInJhdGlvbmFsZSI6IkJhbGFuY2VkIG5lc3RlZCBzY2hlbWUgZGF0YSIsInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceGrammarVector(
                id = "G005",
                uri = "#unknown(a^()",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDUiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYV4oKSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiRXNjYXBlZCB1bnBhaXJlZCBvcGVuaW5nIHBhcmVudGhlc2lzIiwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
            ),
            XmlReferenceGrammarVector(
                id = "G006",
                uri = "#unknown(a^))",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDYiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYV4pKSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiRXNjYXBlZCB1bnBhaXJlZCBjbG9zaW5nIHBhcmVudGhlc2lzIiwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
            ),
        )

    private fun second(): List<XmlReferenceGrammarVector> =
        listOf(
            XmlReferenceGrammarVector(
                id = "G007",
                uri = "#unknown(a^^)",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDciLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYV5eKSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiRXNjYXBlZCBsaXRlcmFsIGNpcmN1bWZsZXgiLCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceGrammarVector(
                id = "G008",
                uri = "#unknown(a^x)",
                reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDgiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYV54KSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJNQUxGT1JNRURfUkVGRVJFTkNFIn0sInJhdGlvbmFsZSI6IkludmFsaWQgY2lyY3VtZmxleCBlc2NhcGUiLCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceGrammarVector(
                id = "G009",
                uri = "#unknown(a^)",
                reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMDkiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYV4pIn0sInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiRXNjYXBlZCBjbG9zZSBjYW5ub3QgY2xvc2UgdGhlIHBvaW50ZXIgcGFydCIsInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceGrammarVector(
                id = "G010",
                uri = "#element(a)xpointer(/)",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMTAiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2VsZW1lbnQoYSl4cG9pbnRlcigvKSJ9LCJyZWNvZ25pemVkSWRzIjpbeyJuYW1lc3BhY2VVcmkiOiIiLCJsb2NhbE5hbWUiOiJJZCIsInZhbHVlUG9saWN5IjoiRVhBQ1RfTkNOQU1FIn1dLCJ4bWxJZFByb2Nlc3NpbmciOnRydWUsImV4cGVjdGVkIjp7Im91dGNvbWUiOiJSRUpFQ1QiLCJyZWFzb24iOiJVTlNVUFBPUlRFRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiUG9pbnRlciBwYXJ0cyBtYXkgYmUgYWRqYWNlbnQ7IG5vIGZhbGxiYWNrIGV2YWx1YXRpb24iLCJzdGF0dXMiOiJQUkVERUNMQVJFRF9OT1RfRVhFQ1VURUQifQ==",
            ),
            XmlReferenceGrammarVector(
                id = "G011",
                uri = "#element(a) xpointer(/)",
                reason = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMTEiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI2VsZW1lbnQoYSkgeHBvaW50ZXIoLykifSwicmVjb2duaXplZElkcyI6W3sibmFtZXNwYWNlVXJpIjoiIiwibG9jYWxOYW1lIjoiSWQiLCJ2YWx1ZVBvbGljeSI6IkVYQUNUX05DTkFNRSJ9XSwieG1sSWRQcm9jZXNzaW5nIjp0cnVlLCJleHBlY3RlZCI6eyJvdXRjb21lIjoiUkVKRUNUIiwicmVhc29uIjoiVU5TVVBQT1JURURfUkVGRVJFTkNFIn0sInJhdGlvbmFsZSI6IlBvaW50ZXIgcGFydHMgbWF5IGhhdmUgWE1MIFMgc2VwYXJhdGlvbjsgc3RpbGwgcHJvZmlsZS11bnN1cHBvcnRlZCIsInN0YXR1cyI6IlBSRURFQ0xBUkVEX05PVF9FWEVDVVRFRCJ9",
            ),
            XmlReferenceGrammarVector(
                id = "G012",
                uri = "#unknown(a))",
                reason = XmlReferenceRejection.MALFORMED_REFERENCE,
                sourceJsonBase64 =
                    "eyJpZCI6IkcwMTIiLCJ4bWwiOiI8ciBJZD1cImFcIi8+IiwicmVmZXJlbmNlIjp7InByZXNlbnQiOnRydWUsInZhbHVlIjoiI3Vua25vd24oYSkpIn0sInJlY29nbml6ZWRJZHMiOlt7Im5hbWVzcGFjZVVyaSI6IiIsImxvY2FsTmFtZSI6IklkIiwidmFsdWVQb2xpY3kiOiJFWEFDVF9OQ05BTUUifV0sInhtbElkUHJvY2Vzc2luZyI6dHJ1ZSwiZXhwZWN0ZWQiOnsib3V0Y29tZSI6IlJFSkVDVCIsInJlYXNvbiI6Ik1BTEZPUk1FRF9SRUZFUkVOQ0UifSwicmF0aW9uYWxlIjoiVHJhaWxpbmcgdW5tYXRjaGVkIGNsb3NlIiwic3RhdHVzIjoiUFJFREVDTEFSRURfTk9UX0VYRUNVVEVEIn0=",
            ),
        )
}
