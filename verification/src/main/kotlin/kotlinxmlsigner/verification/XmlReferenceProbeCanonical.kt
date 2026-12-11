package kotlinxmlsigner.verification

import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalSelectionOptions
import kotlinxmlsigner.internal.c14n.CanonicalSelectionWriter

internal object XmlReferenceProbeCanonical {
    suspend fun assertBytes(session: XmlReferenceProbeSession, vector: XmlReferenceVector) {
        val expected = vector.checks
        expected.canonicalWithComments?.let { assertBytes(write(session, true), it) }
        expected.canonicalWithoutComments?.let { assertBytes(write(session, false), it) }
        expected.snapshotCanonical?.let { assertBytes(write(session, false), it) }
        expected.genericCanonical?.let {
            assertBytes(XmlCanonicalizer().canonicalizeDocument(vector.input.xml), it)
        }
        if (expected.hasSourceOnlyIndexRequirement) {
            XmlReferenceProbeChecks.assertIdMappings(session, vector)
            val serialized = write(session, false).decodeToString(throwOnInvalidSequence = true)
            check(serialized.contains("xml:id=\"a\"")) {
                "The inclusive1.0 fixture did not exercise inherited serialization context."
            }
            XmlReferenceProbeChecks.assertIdMappings(session, vector)
        }
    }

    private fun write(session: XmlReferenceProbeSession, includeComments: Boolean): ByteArray =
        CanonicalSelectionWriter.write(
            selection = session.selection,
            options =
                CanonicalSelectionOptions(
                    isIncludingComments = includeComments,
                    maxOutputBytes = XmlLimits().maxOutputBytes,
                ),
            work = session.work,
        )

    private fun assertBytes(actual: ByteArray, expected: String) {
        check(actual.contentEquals(expected.encodeToByteArray())) {
            "Canonical UTF-8 bytes differ from the frozen fixture."
        }
    }
}
