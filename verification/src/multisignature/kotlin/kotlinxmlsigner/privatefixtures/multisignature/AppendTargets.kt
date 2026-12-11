package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureSelection

internal fun appendLocation(id: String): XmlElementLocation =
    when (id) {
        "A" -> {
            appendChild(listOf(0, 0), "A")
        }
        "B" -> {
            appendChild(listOf(0, 1), "B")
        }
        "Body" -> {
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName = XmlExpandedName(namespaceUri = APPEND_ENVELOPE, localName = "Body"),
                expectedParentName =
                    XmlExpandedName(namespaceUri = APPEND_ENVELOPE, localName = "Envelope"),
            )
        }
        else -> {
            error("Unknown predeclared target.")
        }
    }

private fun appendChild(path: List<Int>, name: String): XmlElementLocation =
    XmlElementLocation(
        elementPath = path,
        expectedName = XmlExpandedName(namespaceUri = APPEND_PAYLOAD, localName = name),
        expectedParentName = XmlExpandedName(namespaceUri = APPEND_ENVELOPE, localName = "Body"),
    )

internal fun appendSelection(slot: Int): XmlSignatureSelection.At =
    XmlSignatureSelection.At(
        XmlElementLocation(
            elementPath = listOf(slot),
            expectedName = XmlExpandedName(namespaceUri = APPEND_DS, localName = "Signature"),
            expectedParentName =
                XmlExpandedName(namespaceUri = APPEND_ENVELOPE, localName = "Envelope"),
        ),
    )

internal fun appendTarget(id: String): XmlSameDocumentReferenceTarget =
    XmlSameDocumentReferenceTarget(referenceUri = "#$id", location = appendLocation(id))

internal fun appendRequirement(id: String): XmlPayloadRequirement =
    XmlPayloadRequirement(location = appendLocation(id), referenceIndex = 0)

internal fun appendIdPolicy(): XmlSignatureIdPolicy =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        isXmlIdProcessing = false,
    )

internal fun appendInput(id: String = "A01"): AppendInput =
    when (id) {
        "A01" -> {
            AppendInput(
                assetId = id,
                oldRole = APPEND_OLD_RSA,
                algorithm = XmlSignatureAlgorithm.RSA_SHA256,
                targets = listOf("A", "B"),
            )
        }
        "A03" -> {
            AppendInput(
                assetId = id,
                oldRole = APPEND_EC256,
                algorithm = XmlSignatureAlgorithm.ECDSA_SHA256,
                targets = listOf("A", "B"),
            )
        }
        "A11" -> {
            AppendInput(
                assetId = id,
                oldRole = APPEND_EC384,
                algorithm = XmlSignatureAlgorithm.ECDSA_SHA384,
                targets = listOf("A", "B"),
            )
        }
        "A19" -> {
            AppendInput(
                assetId = id,
                oldRole = APPEND_EC521,
                algorithm = XmlSignatureAlgorithm.ECDSA_SHA512,
                targets = listOf("A", "B"),
            )
        }
        "A22" -> {
            AppendInput(
                assetId = id,
                oldRole = APPEND_OLD_RSA,
                algorithm = XmlSignatureAlgorithm.RSA_SHA256,
                targets = listOf("A"),
            )
        }
        else -> {
            error("Unknown frozen old source.")
        }
    }

internal fun appendRecipes(): List<AppendRecipe> =
    listOf(
        AppendRecipe(APPEND_NEW_RSA, XmlSignatureAlgorithm.RSA_SHA256),
        AppendRecipe(APPEND_EC256, XmlSignatureAlgorithm.ECDSA_SHA256),
        AppendRecipe(APPEND_EC256, XmlSignatureAlgorithm.ECDSA_SHA384),
        AppendRecipe(APPEND_EC256, XmlSignatureAlgorithm.ECDSA_SHA512),
        AppendRecipe(APPEND_EC384, XmlSignatureAlgorithm.ECDSA_SHA256),
        AppendRecipe(APPEND_EC384, XmlSignatureAlgorithm.ECDSA_SHA384),
        AppendRecipe(APPEND_EC384, XmlSignatureAlgorithm.ECDSA_SHA512),
        AppendRecipe(APPEND_EC521, XmlSignatureAlgorithm.ECDSA_SHA256),
        AppendRecipe(APPEND_EC521, XmlSignatureAlgorithm.ECDSA_SHA384),
        AppendRecipe(APPEND_EC521, XmlSignatureAlgorithm.ECDSA_SHA512),
    )

internal fun appendVerification(
    xml: String,
    signer: AppendSigner,
    target: String = signer.targets.first(),
): AppendVerification =
    AppendVerification(
        xml = xml,
        key = signer.key,
        requirement = appendRequirement(target),
        selection = appendSelection(signer.slot),
    )
