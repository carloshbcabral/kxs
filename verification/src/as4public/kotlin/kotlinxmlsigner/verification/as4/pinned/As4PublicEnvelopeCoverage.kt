package kotlinxmlsigner.verification.as4.pinned

import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlAs4BodyForm
import kotlinxmlsigner.XmlAs4PayloadRequirementKind
import kotlinxmlsigner.XmlAs4UserMessageVerification.Authenticated
import kotlinxmlsigner.XmlAs4UserMessageVerification.RequiresPayloadResolution
import kotlinxmlsigner.XmlAs4UserMessageVerifier
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadElement

internal object As4PublicEnvelopeCoverage {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val pinnedArgumentCount = 3
        require(args.size == pinnedArgumentCount + 1)
        PinnedAs4Consumer.main(args.copyOfRange(fromIndex = 0, toIndex = pinnedArgumentCount))
        val capture = Path.of(args.last())
        val signer =
            Files.newInputStream(capture.resolve("signer.der")).use { input ->
                val parsed = CertificateFactory.getInstance("X.509").generateCertificate(input)
                check(parsed is X509Certificate)
                parsed
            }
        val verifier = XmlAs4UserMessageVerifier()

        val wholeBody =
            verifier.verifyWithPinnedCertificate(readEnvelope(capture, "AS4001"), signer)
        check(
            wholeBody is Authenticated && wholeBody.bodyForm == XmlAs4BodyForm.DECLARED_WHOLE_BODY,
        )
        check(wholeBody.body.referenceIndex == 0)
        val bodyRoot = wholeBody.body.root
        check(
            bodyRoot.name ==
                XmlExpandedName(
                    namespaceUri = "http://www.w3.org/2003/05/soap-envelope",
                    localName = "Body",
                ),
        )
        val bodyChild = bodyRoot.content().filterIsInstance<XmlPayloadElement>().single()
        check(bodyChild.name == XmlExpandedName(namespaceUri = "", localName = "Report"))
        val metadata = wholeBody.metadata
        check(metadata.message.messageId == "dispatch@example.test")
        check(metadata.message.timestamp.toString() == "2026-11-24T13:00:00Z")
        check(metadata.from.partyIds.single().value == "urn:sample:sender")
        check(metadata.to.partyIds.single().value == "urn:sample:receiver")
        check(metadata.collaboration.service == "urn:sample:shipment")
        check(metadata.collaboration.action == "Submit")
        check(metadata.collaboration.conversationId == "routine-42")
        System.out.println("PASS AS4001 public envelope exposes the declared whole Body")

        val fragment = verifier.verifyWithPinnedCertificate(readEnvelope(capture, "AS4013"), signer)
        check(fragment is RequiresPayloadResolution)
        val requirement = fragment.requirements.single()
        check(requirement.kind == XmlAs4PayloadRequirementKind.BODY_FRAGMENT)
        check(requirement.href == "#report")
        System.out.println("PASS AS4013 public envelope declares the unresolved Body fragment")
    }
}

private fun readEnvelope(root: Path, id: String): String =
    Files.readAllBytes(root.resolve("$id.dat")).decodeToString(throwOnInvalidSequence = true)
