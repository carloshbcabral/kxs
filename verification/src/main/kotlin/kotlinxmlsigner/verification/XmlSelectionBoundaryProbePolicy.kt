package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.xml.XmlIdIndex
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.XmlName

private const val BOUNDARY_XML_NAMESPACE: String = "http://www.w3.org/XML/1998/namespace"

internal object XmlSelectionBoundaryProbePolicy {
    fun policy(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        when (vector.variant) {
            "REGISTRY_ZERO",
            "REGISTRY_DUPLICATE" -> registry(vector, checkpoint)
            "WRONG_XML_ID",
            "BAD_NAME",
            "BAD_NAMESPACE_UTF16" -> invalidRegistration(vector, checkpoint)
            "NAME_BYTES" -> nameBytes(vector, checkpoint)
            "EXPLICIT_XML_ID" -> explicitXmlId(checkpoint)
            else -> error("The boundary ID registration operation is unknown.")
        }
    }

    fun normalizeId(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        check(vector.variant == "NORMALIZE")
        XmlIdIndex.normalize(
            value = XmlSelectionBoundaryProbeOperations.text(vector),
            policy = XmlIdValuePolicy.EXACT_NCNAME,
            limits = XmlReferenceLimits(maxIdValueUtf8Bytes = vector.numbers.first()),
            checkpoint = checkpoint,
        )
    }

    private fun registry(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val ordinary = XmlIdRegistration(namespaceUri = "", localName = "Id")
        val registrations =
            if (vector.variant == "REGISTRY_DUPLICATE") {
                listOf(ordinary, ordinary)
            } else {
                listOf(ordinary)
            }
        XmlIdPolicy(
            registrations = registrations,
            limits = XmlReferenceLimits(maxRegistryEntries = vector.numbers.first()),
            checkpoint = checkpoint,
        )
    }

    private fun invalidRegistration(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val registration =
            when (vector.variant) {
                "WRONG_XML_ID" ->
                    XmlIdRegistration(
                        namespaceUri = "urn:boundary-private",
                        localName = "Id",
                        valuePolicy = XmlIdValuePolicy.XML_ID,
                    )
                "BAD_NAME" -> XmlIdRegistration(namespaceUri = "", localName = "bad:name")
                "BAD_NAMESPACE_UTF16" ->
                    XmlIdRegistration(
                        namespaceUri = XmlSelectionBoundaryProbeOperations.text(vector),
                        localName = "Id",
                    )
                else -> error("The invalid registration variant is unknown.")
            }
        XmlIdPolicy(registrations = listOf(registration), checkpoint = checkpoint)
    }

    private fun explicitXmlId(checkpoint: () -> Unit) {
        val name = XmlName(namespaceUri = BOUNDARY_XML_NAMESPACE, localName = "id", prefix = "xml")
        check(XmlIdPolicy(isXmlIdProcessing = false).valuePolicy(name) == null)
        val policy =
            XmlIdPolicy(
                registrations =
                    listOf(
                        XmlIdRegistration(
                            namespaceUri = BOUNDARY_XML_NAMESPACE,
                            localName = "id",
                            valuePolicy = XmlIdValuePolicy.EXACT_NCNAME,
                        ),
                    ),
                isXmlIdProcessing = false,
                checkpoint = checkpoint,
            )
        check(policy.valuePolicy(name) == XmlIdValuePolicy.XML_ID)
    }

    private fun nameBytes(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val name = XmlSelectionBoundaryProbeOperations.text(vector)
        val registration = XmlIdRegistration(namespaceUri = "", localName = name)
        val accepted =
            XmlIdPolicy(
                registrations = listOf(registration),
                limits = XmlReferenceLimits(maxIdValueUtf8Bytes = vector.numbers.first()),
                checkpoint = checkpoint,
            )
        check(
            accepted.valuePolicy(XmlName(namespaceUri = "", localName = name, prefix = "")) ==
                XmlIdValuePolicy.EXACT_NCNAME,
        )
        XmlIdPolicy(
            registrations = listOf(registration),
            limits = XmlReferenceLimits(maxIdValueUtf8Bytes = vector.numbers[1]),
            checkpoint = checkpoint,
        )
    }
}
