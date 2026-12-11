package kotlinxmlsigner.verification.as4.pinned

import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlAs4BodyForm
import kotlinxmlsigner.XmlAs4PayloadRequirementKind
import kotlinxmlsigner.XmlAs4UserMessageVerification
import kotlinxmlsigner.XmlAs4UserMessageVerification.Authenticated
import kotlinxmlsigner.XmlAs4UserMessageVerification.Rejected
import kotlinxmlsigner.XmlAs4UserMessageVerification.RequiresPayloadResolution
import kotlinxmlsigner.XmlAs4UserMessageVerifier
import kotlinxmlsigner.XmlExpandedName

private const val TASK_ROLE = "urn:synthetic:as4:recipient"
private const val EBMS = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"
private const val SOAP = "http://www.w3.org/2003/05/soap-envelope"

internal object PinnedAs4Consumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val root = File(args[0])
        val signer = certificate(File(args[1]))
        val unrelated = certificate(File(args[2]))
        val verifier = XmlAs4UserMessageVerifier()
        val standard = File(root, "default.xml").readText()
        assertAuthenticated(verifier.verifyWithPinnedCertificate(standard, signer))
        System.out.println("PASS caller-pinned X509 issued exact AS4 metadata and Body")

        val targeted = File(root, "targeted.xml").readText()
        val selected =
            verifier.verifyWithPinnedCertificate(targeted, signer, expectedTarget = TASK_ROLE)
        assertAuthenticated(selected)
        check(
            verifier.verifyWithPinnedCertificate(targeted, signer) == Rejected.SOAP_AUTHENTICATION,
        )
        System.out.println("PASS explicit recipient binds all three required parts")

        check(
            verifier.verifyWithPinnedCertificate(standard, unrelated) ==
                Rejected.SOAP_AUTHENTICATION,
        )
        System.out.println("PASS unrelated trust pin exposes no AS4 parts")

        val unsignedMessaging = File(root, "body-token.xml").readText()
        check(
            verifier.verifyWithPinnedCertificate(unsignedMessaging, signer) ==
                Rejected.SOAP_AUTHENTICATION,
        )
        System.out.println("PASS signed Body and token require exact Messaging coverage")

        val unsignedToken = File(root, "body-messaging.xml").readText()
        check(
            verifier.verifyWithPinnedCertificate(unsignedToken, signer) ==
                Rejected.SOAP_AUTHENTICATION,
        )
        System.out.println("PASS signed Body and Messaging require exact X509 token coverage")

        val attachment = File(root, "mime.xml").readText()
        val unresolved = verifier.verifyWithPinnedCertificate(attachment, signer)
        check(unresolved is RequiresPayloadResolution)
        val requirement = unresolved.requirements.single()
        check(requirement.kind == XmlAs4PayloadRequirementKind.MIME_CONTENT_ID)
        check(requirement.href == "cid:order@example.invalid")
        System.out.println("PASS pinned envelope leaves attachment integrity unresolved")

        assertAuthenticated(
            verifier.verify(unsignedToken, signer.publicKey),
            expectedMessagingIndex = 1,
        )
        check(verifier.verify(standard, signer.publicKey) == Rejected.SOAP_AUTHENTICATION)
        System.out.println("PASS existing PublicKey entry retains its exact coverage contract")
    }
}

private fun assertAuthenticated(
    result: XmlAs4UserMessageVerification,
    expectedMessagingIndex: Int = 2,
) {
    check(result is Authenticated)
    check(result.bodyForm == XmlAs4BodyForm.DECLARED_WHOLE_BODY)
    check(
        result.body.referenceIndex == 0 &&
            result.messaging.referenceIndex == expectedMessagingIndex,
    )
    check(result.body.root.name == XmlExpandedName(namespaceUri = SOAP, localName = "Body"))
    check(result.body.root.observedLocation.elementPath == listOf(1))
    check(
        result.messaging.root.name == XmlExpandedName(namespaceUri = EBMS, localName = "Messaging"),
    )
    check(result.messaging.root.observedLocation.elementPath == listOf(0, 1))
    val metadata = result.metadata
    check(metadata.message.messageId == "synthetic-as4@example.invalid")
    check(metadata.from.partyIds.single().value == "urn:synthetic:sender")
    check(metadata.to.partyIds.single().value == "urn:synthetic:recipient")
    check(metadata.collaboration.action == "Submit")
}

private fun certificate(file: File): X509Certificate =
    file.inputStream().use { input ->
        val parsed = CertificateFactory.getInstance("X.509").generateCertificate(input)
        check(parsed is X509Certificate)
        parsed
    }
