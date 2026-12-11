package kotlinxmlsigner.qualification.saml

import java.security.KeyPair
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSamlAssertionSignatureCreation
import kotlinxmlsigner.XmlSamlAssertionTrust
import kotlinxmlsigner.XmlSamlResponseSignatureCreation
import kotlinxmlsigner.XmlSamlResponseTrust
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerifier

private const val PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
private const val ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
private val responseName = XmlExpandedName(namespaceUri = PROTOCOL, localName = "Response")
private val assertionName = XmlExpandedName(namespaceUri = ASSERTION, localName = "Assertion")

internal suspend fun runSamlSmokeCases(
    fixtures: SamlFixtures,
    rsa: KeyPair,
    ec: KeyPair,
    report: (String) -> Unit,
) {
    responseSmoke(fixtures.xml("response-with-issuer.xml"), ec)
    report("RESPONSE_ECDSA_CREATE_VERIFY")
    assertionSmoke(fixtures.xml("unsigned-assertion.xml"), rsa)
    report("ASSERTION_RSA_CREATE_VERIFY")
}

private suspend fun responseSmoke(xml: String, keys: KeyPair) {
    val signed =
        XmlSignatureCreator()
            .createSamlResponse(
                xml = xml,
                privateKey = keys.private,
                publicKey = keys.public,
                signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256,
            )
    check(signed is XmlSamlResponseSignatureCreation.Created)
    val proof =
        XmlSignatureVerifier()
            .verifySamlResponse(
                xml = signed.xml,
                requiredPayload = required(responseName),
                trust = XmlSamlResponseTrust(listOf(keys.public)),
            )
    val payload =
        verifyExactRoot(
            verification = proof.verification,
            payload = proof.payload,
            trustedKeyIndex = proof.trustedKeyIndex,
            root = responseName,
            id = "_responseSuccess",
        )
    check(
        payload.root.content().filterIsInstance<XmlPayloadElement>().any {
            it.name == assertionName
        },
    )
}

private suspend fun assertionSmoke(xml: String, keys: KeyPair) {
    val signed =
        XmlSignatureCreator()
            .createSamlAssertion(
                xml = xml,
                privateKey = keys.private,
                publicKey = keys.public,
            )
    check(signed is XmlSamlAssertionSignatureCreation.Created)
    val proof =
        XmlSignatureVerifier()
            .verifySamlAssertion(
                xml = signed.xml,
                requiredPayload = required(assertionName),
                trust = XmlSamlAssertionTrust(listOf(keys.public)),
            )
    verifyExactRoot(
        verification = proof.verification,
        payload = proof.payload,
        trustedKeyIndex = proof.trustedKeyIndex,
        root = assertionName,
        id = "_assertion1",
    )
}
