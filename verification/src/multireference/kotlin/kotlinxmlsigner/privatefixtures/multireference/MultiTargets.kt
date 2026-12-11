package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureIdPolicy

internal fun multiLocation(id: String): XmlElementLocation =
    when (id) {
        "R",
        "Body" -> {
            multiContainerLocation(isRoot = id == "R")
        }
        "A" -> {
            multiChild(
                path = listOf(0, 0),
                name = "A",
                parentNamespace = MULTI_ENVELOPE_NAMESPACE,
                parent = "Body",
            )
        }
        "B" -> {
            multiChild(
                path = listOf(0, 1),
                name = "B",
                parentNamespace = MULTI_ENVELOPE_NAMESPACE,
                parent = "Body",
            )
        }
        "C" -> {
            multiChild(
                path = listOf(0, 2),
                name = "Other",
                parentNamespace = MULTI_ENVELOPE_NAMESPACE,
                parent = "Body",
            )
        }
        "D" -> {
            multiChild(
                path = listOf(0, 0, 0),
                name = "Value",
                parentNamespace = "urn:payload",
                parent = "A",
            )
        }
        "M" -> {
            XmlElementLocation(
                elementPath = listOf(0, 2),
                expectedName = XmlExpandedName(namespaceUri = MULTI_DS, localName = "Manifest"),
                expectedParentName =
                    XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Body"),
            )
        }
        else -> {
            check(id.matches(Regex("T[0-9]{2}")))
            multiChild(
                path = listOf(0, id.drop(1).toInt()),
                name = "T",
                parentNamespace = MULTI_ENVELOPE_NAMESPACE,
                parent = "Body",
            )
        }
    }

private fun multiContainerLocation(isRoot: Boolean): XmlElementLocation =
    if (isRoot) {
        XmlElementLocation(
            elementPath = emptyList(),
            expectedName =
                XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Envelope"),
            expectedParentName = null,
        )
    } else {
        XmlElementLocation(
            elementPath = listOf(0),
            expectedName =
                XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Body"),
            expectedParentName =
                XmlExpandedName(namespaceUri = MULTI_ENVELOPE_NAMESPACE, localName = "Envelope"),
        )
    }

internal fun multiChild(
    path: List<Int>,
    name: String,
    parentNamespace: String,
    parent: String,
): XmlElementLocation =
    XmlElementLocation(
        elementPath = path,
        expectedName = XmlExpandedName(namespaceUri = "urn:payload", localName = name),
        expectedParentName = XmlExpandedName(namespaceUri = parentNamespace, localName = parent),
    )

internal fun multiTarget(id: String): XmlSameDocumentReferenceTarget =
    XmlSameDocumentReferenceTarget(referenceUri = "#$id", location = multiLocation(id))

internal fun multiRequirement(id: String, referenceIndex: Int): XmlPayloadRequirement =
    XmlPayloadRequirement(location = multiLocation(id), referenceIndex = referenceIndex)

internal fun multiIdPolicy(): XmlSignatureIdPolicy =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        isXmlIdProcessing = false,
    )

internal fun multiRecipes(): List<MultiRecipe> =
    listOf(
        MultiRecipe(MULTI_RSA, XmlSignatureAlgorithm.RSA_SHA256),
        MultiRecipe(MULTI_EC256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        MultiRecipe(MULTI_EC256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        MultiRecipe(MULTI_EC256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
        MultiRecipe(MULTI_EC384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        MultiRecipe(MULTI_EC384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        MultiRecipe(MULTI_EC384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
        MultiRecipe(MULTI_EC521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        MultiRecipe(MULTI_EC521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        MultiRecipe(MULTI_EC521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
    )
