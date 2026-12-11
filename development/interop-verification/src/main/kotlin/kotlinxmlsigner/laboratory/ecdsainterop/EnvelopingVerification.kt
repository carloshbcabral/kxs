package kotlinxmlsigner.laboratory.ecdsainterop

import java.security.PublicKey
import org.apache.xml.security.signature.XMLSignature
import org.w3c.dom.Document

private const val EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
private const val ALGORITHM_ATTRIBUTE: String = "Algorithm"

/**
 * Independent native booleans stay distinct from exceptions and are correlated with diagnostics.
 */
internal fun envelopingObservations(
    id: String,
    original: ByteArray,
    key: PublicKey,
    expectedSignatureUri: String,
): List<EnvelopingNativeObservation> {
    require(id.matches(Regex("EE0(?:0[1-9]|1[0-9]|20)")))
    return EnvelopingScenario.entries.map { scenario ->
        System.err.println("ORACLE_CASE_BEGIN\t$id\t${scenario.name}")
        try {
            observeEnveloping(
                original = original,
                key = key,
                expectedSignatureUri = expectedSignatureUri,
                scenario = scenario,
            )
        } finally {
            System.err.println("ORACLE_CASE_END\t$id\t${scenario.name}")
        }
    }
}

private fun observeEnveloping(
    original: ByteArray,
    key: PublicKey,
    expectedSignatureUri: String,
    scenario: EnvelopingScenario,
): EnvelopingNativeObservation {
    val document = parseXml(original)
    val root = signatureElement(document)
    check(root === document.documentElement)
    val objects = root.children().filter { it.namespaceURI == DS && it.localName == "Object" }
    check(objects.size == 1)
    val payload = objects.single()
    check(payload.getAttribute("Id") == "enveloping-object")
    payload.setIdAttributeNS(null, "Id", true)
    checkEnvelopingReference(document, expectedSignatureUri)
    mutateEnveloping(document, scenario)
    val signature = XMLSignature(root, "", true)
    val signedInfo = signature.signedInfo
    val algorithm = signedInfo.signatureAlgorithm
    algorithm.initVerify(key)
    algorithm.update(signedInfo.canonicalizedOctetStream)
    val isSignatureValid = algorithm.verify(signature.signatureValue)
    val isReferenceValid = signedInfo.verifyReferences()
    val isFullValid = signature.checkSignatureValue(key)
    check(isSignatureValid == (scenario != EnvelopingScenario.SIGNED_INFO_TAMPER))
    check(isReferenceValid == (scenario != EnvelopingScenario.PAYLOAD_TAMPER))
    check(isFullValid == (scenario == EnvelopingScenario.ORIGINAL))
    return EnvelopingNativeObservation(
        scenario = scenario,
        isSignatureValid = isSignatureValid,
        isReferenceValid = isReferenceValid,
        isFullValid = isFullValid,
    )
}

private fun mutateEnveloping(document: Document, scenario: EnvelopingScenario): Unit {
    when (scenario) {
        EnvelopingScenario.ORIGINAL -> {
            return
        }
        EnvelopingScenario.PAYLOAD_TAMPER -> {
            val values = document.getElementsByTagNameNS("*", "value")
            check(values.length == 1 && values.item(0).textContent == "payload-value")
            values.item(0).textContent = "independent-tampered-value"
        }
        EnvelopingScenario.SIGNED_INFO_TAMPER -> {
            signatureElement(document)
                .child(namespace = DS, local = "SignedInfo")
                .setAttributeNS(null, "Id", "modified-signedinfo")
        }
    }
}

private fun checkEnvelopingReference(document: Document, expectedSignatureUri: String): Unit {
    val signedInfo = signatureElement(document).child(namespace = DS, local = "SignedInfo")
    check(
        signedInfo
            .child(namespace = DS, local = "SignatureMethod")
            .getAttribute(ALGORITHM_ATTRIBUTE) == expectedSignatureUri,
    )
    check(
        signedInfo
            .child(namespace = DS, local = "CanonicalizationMethod")
            .getAttribute(ALGORITHM_ATTRIBUTE) == EXCLUSIVE,
    )
    val references =
        signedInfo.children().filter { it.namespaceURI == DS && it.localName == "Reference" }
    check(references.size == 1)
    val reference = references.single()
    check(reference.getAttribute("URI") == "#enveloping-object")
    val transforms = reference.child(namespace = DS, local = "Transforms").children()
    check(
        transforms.size == 1 && transforms.single().getAttribute(ALGORITHM_ATTRIBUTE) == EXCLUSIVE,
    )
    check(
        reference.child(namespace = DS, local = "DigestMethod").getAttribute(ALGORITHM_ATTRIBUTE) ==
            "http://www.w3.org/2001/04/xmlenc#sha256",
    )
}

internal enum class EnvelopingScenario {
    ORIGINAL,
    PAYLOAD_TAMPER,
    SIGNED_INFO_TAMPER,
}

internal data class EnvelopingNativeObservation(
    val scenario: EnvelopingScenario,
    val isSignatureValid: Boolean,
    val isReferenceValid: Boolean,
    val isFullValid: Boolean,
)
