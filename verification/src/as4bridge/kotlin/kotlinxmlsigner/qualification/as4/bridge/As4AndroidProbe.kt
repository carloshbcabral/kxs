package kotlinxmlsigner.qualification.as4.bridge

import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.as4.As4AssociatedPart
import kotlinxmlsigner.internal.as4.As4AssociationResult
import kotlinxmlsigner.internal.as4.As4MultipartAssociation
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.soap.SoapAttachmentMedia
import kotlinxmlsigner.internal.soap.SoapAttachmentMembership
import kotlinxmlsigner.internal.soap.SoapMultipartLimits
import kotlinxmlsigner.internal.soap.SoapMultipartReader
import kotlinxmlsigner.internal.soap.SoapSwaContentVerification
import kotlinxmlsigner.internal.soap.SoapSwaLimits

/** Test-only ABI for the independently compiled instrumentation application. */
public object As4AndroidProbe {
    /** Returns the ordered observable fields for the supplied test message and certificate pin. */
    public suspend fun observe(
        certificateDer: ByteArray,
        received: ByteArray,
        contentType: String?,
        mediaPolicy: String,
    ): String {
        val certificate =
            certificateDer.inputStream().use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
        val policy = decodePolicy(mediaPolicy)
        val receiver = createReceiver()
        val result =
            if (contentType == null) {
                check(policy.isEmpty())
                receiver.verifyEnvelope(
                    xml = received.decodeToString(throwOnInvalidSequence = true),
                    expectedCertificate = certificate,
                )
            } else {
                receiver.verifyMultipart(
                    contentType = contentType,
                    wire = received,
                    expectedCertificate = certificate,
                    expectedMedia = policy,
                )
            }
        return summarizeAssociation(result)
    }
}

private fun decodePolicy(value: String): Map<String, SoapAttachmentMedia> {
    if (value.isEmpty()) return emptyMap()
    return value.split(';').associate { binding ->
        val columns = binding.split('|')
        require(columns.size == 2)
        columns[0] to SoapAttachmentMedia.valueOf(columns[1])
    }
}

private fun createReceiver() =
    As4MultipartAssociation(
        reader =
            SoapMultipartReader(
                SoapMultipartLimits(
                    maxWireBytes = 32_768,
                    maxParts = 4,
                    maxHeaderBytes = 512,
                    maxDecodedBytes = 16_384,
                ),
            ),
        verifier =
            SoapSwaContentVerification(
                options =
                    SignatureVerificationOptions(
                        xml = XmlLimits(),
                        reference = XmlSignatureReferenceLimits(),
                        signature = XmlSignatureLimits(maxReferences = 12),
                        receipt = XmlSignatureReceiptLimits(),
                        rsa = XmlSignatureRsaPolicy(),
                    ),
                attachmentLimits = SoapSwaLimits(maxInputBytes = 512, maxDigestBytes = 512),
            ),
        membership = SoapAttachmentMembership(maxParts = 12, maxIdentifierBytes = 512),
    )

internal suspend fun summarizeAssociation(result: As4AssociationResult): String =
    when (result) {
        is As4AssociationResult.Rejected -> {
            listOf(
                    "REJECTED",
                    result.reason.name,
                    result.envelopeReason?.name.orEmpty(),
                    result.mimeReason?.name.orEmpty(),
                )
                .joinToString("|")
        }
        is As4AssociationResult.Authenticated -> {
            val metadata = result.metadata
            val claims =
                listOf(
                    metadata.message.messageId,
                    metadata.message.timestamp.toString(),
                    metadata.from.partyIds.single().value,
                    metadata.to.partyIds.single().value,
                    metadata.collaboration.service,
                    metadata.collaboration.action,
                    metadata.collaboration.conversationId,
                )
            val parts = result.parts.map { summarizePart(it) }
            (listOf("AUTHENTICATED") + claims + parts).joinToString("|")
        }
    }

private suspend fun summarizePart(part: As4AssociatedPart): String =
    when (part) {
        is As4AssociatedPart.Body -> {
            val root = part.payload.root
            val children = root.content().filterIsInstance<XmlPayloadElement>()
            val childNames =
                children.joinToString(",") { it.name.namespaceUri + "#" + it.name.localName }
            listOf(
                    "BODY",
                    root.name.namespaceUri,
                    root.name.localName,
                    part.payload.referenceIndex.toString(),
                    childNames,
                )
                .joinToString(";")
        }
        is As4AssociatedPart.Mime -> {
            val bytes = part.copyTransferDecodedBytes()
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
            val size = bytes.size
            bytes.fill(0)
            check(
                MessageDigest.getInstance("SHA-256")
                    .digest(part.copyTransferDecodedBytes())
                    .toHexString() == digest,
            )
            listOf(
                    "MIME",
                    part.declarationHref,
                    part.contentId,
                    part.signedReference,
                    part.media.name,
                    part.transform.name,
                    size.toString(),
                    digest,
                )
                .joinToString(";")
        }
    }
