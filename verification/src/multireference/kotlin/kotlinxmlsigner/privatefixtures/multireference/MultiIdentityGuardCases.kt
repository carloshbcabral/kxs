package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureIdPolicy

internal class MultiIdentityGuardCases(private val guard: MultiGuardRunner) {
    suspend fun run(): Unit {
        guard.reject(
            id = "C09",
            expected = "SIGNATURE.SIGNATURE_SELECTION",
            configuration = MultiGuardConfiguration(asset = "assets/existing-signature.xml"),
        )
        guard.reject(
            id = "C10",
            expected = "REFERENCE.DUPLICATE_ID",
            configuration = MultiGuardConfiguration(asset = "assets/duplicate-id.xml"),
        )
        guard.reject(
            id = "C11",
            expected = "REFERENCE.UNRESOLVED_REFERENCE",
            configuration =
                MultiGuardConfiguration(
                    targets = listOf(XmlSameDocumentReferenceTarget("#M", multiLocation("A"))),
                ),
        )
        guard.reject(
            id = "C12",
            expected = MULTI_REFERENCE_LOCATION_MISMATCH,
            configuration =
                MultiGuardConfiguration(
                    targets = listOf(XmlSameDocumentReferenceTarget("#A", multiLocation("B"))),
                ),
        )
        guard.reject(
            id = "C13",
            expected = MULTI_REFERENCE_LOCATION_MISMATCH,
            configuration =
                MultiGuardConfiguration(
                    targets = listOf(XmlSameDocumentReferenceTarget("#A", wrongName())),
                ),
        )
        guard.reject(
            id = "C14",
            expected = MULTI_REFERENCE_LOCATION_MISMATCH,
            configuration =
                MultiGuardConfiguration(
                    targets = listOf(XmlSameDocumentReferenceTarget("#A", wrongParent())),
                ),
        )
        guard.reject(
            id = "C15",
            expected = "REFERENCE.UNRESOLVED_REFERENCE",
            configuration =
                MultiGuardConfiguration(policy = XmlSignatureIdPolicy(isXmlIdProcessing = false)),
        )
        guard.reject(
            id = "C16",
            expected = "SIGNATURE.UNSUPPORTED_MANIFEST",
            configuration =
                MultiGuardConfiguration(
                    asset = "assets/manifest.xml",
                    targets = listOf(multiTarget("M")),
                ),
        )
    }

    private fun wrongName(): XmlElementLocation =
        XmlElementLocation(
            elementPath = listOf(0, 0),
            expectedName = XmlExpandedName(namespaceUri = "urn:payload", localName = "Wrong"),
            expectedParentName =
                XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Body"),
        )

    private fun wrongParent(): XmlElementLocation =
        XmlElementLocation(
            elementPath = listOf(0, 0),
            expectedName = XmlExpandedName(namespaceUri = "urn:payload", localName = "A"),
            expectedParentName =
                XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Wrong"),
        )
}
