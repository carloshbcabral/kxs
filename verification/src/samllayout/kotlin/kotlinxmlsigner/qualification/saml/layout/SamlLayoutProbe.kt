package kotlinxmlsigner.qualification.saml.layout

import java.io.File
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSamlAssertionSignatureCreation
import kotlinxmlsigner.XmlSamlAssertionTrust
import kotlinxmlsigner.XmlSamlMetadataSignatureCreation
import kotlinxmlsigner.XmlSamlMetadataTrust
import kotlinxmlsigner.XmlSamlMetadataVerifier
import kotlinxmlsigner.XmlSamlResponseSignatureCreation
import kotlinxmlsigner.XmlSamlResponseTrust
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier
import org.w3c.dom.Element

private data class Creation(val signed: String?, val failure: XmlSignatureFailure?)

private data class Verification(val result: XmlSignatureVerification, val trustedKeyIndex: Int?)

internal fun main(args: Array<String>): Unit = runBlocking {
    require(args.size == 2)
    val rsa = KeyFactory.getInstance("RSA")
    val keyBytes = File(args[0]).readBytes()
    val privateKey =
        try {
            rsa.generatePrivate(PKCS8EncodedKeySpec(keyBytes))
        } finally {
            keyBytes.fill(0)
        }
    val publicKey = rsa.generatePublic(X509EncodedKeySpec(File(args[1]).readBytes()))
    val keys = KeyPair(publicKey, privateKey)
    val creator = XmlSignatureCreator()
    for (fixture in fixtures()) {
        val result = create(creator, fixture, keys)
        val children = fixture.signedChildren
        if (children == null) {
            val failure = result.failure as? XmlSignatureFailure.Signature
            check(result.signed == null && failure?.reason == XmlSignatureRejection.STRUCTURE) {
                "${fixture.id}: expected typed structure rejection, got ${failure?.run { reason.name }.orEmpty()}"
            }
            System.out.println("${fixture.id} STRUCTURE")
        } else {
            val signed =
                checkNotNull(result.signed) { "${fixture.id}: expected successful creation" }
            verifyDirectLayout(signed, fixture, children)
            verifyPublicOutcome(
                signed = signed,
                fixture = fixture,
                expected = children,
                keys = keys,
            )
            val digest = MessageDigest.getInstance("SHA-256").digest(signed.encodeToByteArray())
            System.out.println("${fixture.id} ${digest.toHexString()}")
        }
    }
}

private suspend fun create(
    creator: XmlSignatureCreator,
    fixture: Fixture,
    keys: KeyPair,
): Creation =
    when (fixture.profile) {
        Profile.RESPONSE ->
            when (val item = creator.createSamlResponse(fixture.xml, keys.private, keys.public)) {
                is XmlSamlResponseSignatureCreation.Created -> Creation(item.xml, null)
                is XmlSamlResponseSignatureCreation.Rejected -> Creation(null, item.failure)
            }
        Profile.ASSERTION ->
            when (val item = creator.createSamlAssertion(fixture.xml, keys.private, keys.public)) {
                is XmlSamlAssertionSignatureCreation.Created -> Creation(item.xml, null)
                is XmlSamlAssertionSignatureCreation.Rejected -> Creation(null, item.failure)
            }
        Profile.ENTITY,
        Profile.GROUP ->
            when (val item = creator.createSamlMetadata(fixture.xml, keys.private, keys.public)) {
                is XmlSamlMetadataSignatureCreation.Created -> Creation(item.xml, null)
                is XmlSamlMetadataSignatureCreation.Rejected -> Creation(null, item.failure)
            }
    }

private fun verifyDirectLayout(
    signed: String,
    fixture: Fixture,
    expected: List<XmlExpandedName>,
) {
    val factory = DocumentBuilderFactory.newInstance()
    factory.isNamespaceAware = true
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setAttribute("http://javax.xml.XMLConstants/property/accessExternalDTD", "")
    factory.setAttribute("http://javax.xml.XMLConstants/property/accessExternalSchema", "")
    val document = factory.newDocumentBuilder().parse(signed.byteInputStream())
    val root = document.documentElement
    check(
        root.expandedName() == fixture.profile.nameOfRoot && root.getAttribute("ID") == fixture.id,
    )
    val members = root.childNodes
    val actual =
        (0 until members.length).mapNotNull { (members.item(it) as? Element)?.expandedName() }
    check(actual == expected) { "${fixture.id}: unexpected authored direct elements $actual" }
}

private fun Element.expandedName() =
    XmlExpandedName(namespaceUri = namespaceURI.orEmpty(), localName = localName)

private suspend fun verifyPublicOutcome(
    signed: String,
    fixture: Fixture,
    expected: List<XmlExpandedName>,
    keys: KeyPair,
) {
    val required =
        XmlPayloadRequirement(
            XmlElementLocation(emptyList(), fixture.profile.nameOfRoot, expectedParentName = null),
        )
    val check =
        when (fixture.profile) {
            Profile.RESPONSE ->
                XmlSignatureVerifier()
                    .verifySamlResponse(signed, required, XmlSamlResponseTrust(listOf(keys.public)))
                    .let {
                        Verification(it.verification, it.trustedKeyIndex)
                    }
            Profile.ASSERTION ->
                XmlSignatureVerifier()
                    .verifySamlAssertion(
                        signed,
                        required,
                        XmlSamlAssertionTrust(listOf(keys.public)),
                    )
                    .let {
                        Verification(it.verification, it.trustedKeyIndex)
                    }
            Profile.ENTITY,
            Profile.GROUP ->
                XmlSamlMetadataVerifier()
                    .verify(signed, required, XmlSamlMetadataTrust(listOf(keys.public)))
                    .let {
                        Verification(it.verification, it.trustedKeyIndex)
                    }
        }
    val result = check.result
    check(result is XmlSignatureChecked) {
        "${fixture.id}: public verification rejected the authored layout"
    }
    check(
        result.signature == XmlSignatureCheckState.VALID &&
            result.integrity == XmlSignatureCheckState.VALID,
    )
    check(
        result.references.single().state == XmlSignatureCheckState.VALID &&
            check.trustedKeyIndex == 0,
    )
    val payload = checkNotNull(result.payload)
    check(payload.referenceIndex == 0 && payload.root.name == fixture.profile.nameOfRoot)
    check(
        payload.root
            .attributes()
            .single { it.name == XmlExpandedName(namespaceUri = "", localName = "ID") }
            .canonicalValue == fixture.id,
    )
    val children = payload.root.content().filterIsInstance<XmlPayloadElement>().map { it.name }
    check(children == expected.filterNot { it == signatureName }) {
        "${fixture.id}: payload projection differs"
    }
}
