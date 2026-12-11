package kotlinxmlsigner.internal.as4

import java.security.cert.X509Certificate
import java.util.Collections
import kotlinxmlsigner.XmlAs4PayloadRequirementKind
import kotlinxmlsigner.XmlAs4UserMessageMetadata
import kotlinxmlsigner.XmlAs4UserMessageVerification
import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.soap.SoapAttachmentContentException
import kotlinxmlsigner.internal.soap.SoapAttachmentMedia
import kotlinxmlsigner.internal.soap.SoapAttachmentMembership
import kotlinxmlsigner.internal.soap.SoapAttachmentMembershipException
import kotlinxmlsigner.internal.soap.SoapAttachmentMembershipFailure
import kotlinxmlsigner.internal.soap.SoapMultipartException
import kotlinxmlsigner.internal.soap.SoapMultipartFailure
import kotlinxmlsigner.internal.soap.SoapMultipartReader
import kotlinxmlsigner.internal.soap.SoapMultipartType
import kotlinxmlsigner.internal.soap.SoapSwaAttachmentWitness
import kotlinxmlsigner.internal.soap.SoapSwaAuthenticated
import kotlinxmlsigner.internal.soap.SoapSwaContentVerification
import kotlinxmlsigner.internal.soap.SoapSwaPart
import kotlinxmlsigner.internal.soap.SoapSwaRequirements
import kotlinxmlsigner.internal.soap.SoapSwaTransform

internal sealed interface As4AssociatedPart {
    data class Body(val payload: XmlProtectedPayload) : As4AssociatedPart

    class Mime(val declarationHref: String, private val part: SoapSwaAttachmentWitness) :
        As4AssociatedPart {
        val contentId: String
            get() = part.contentId

        val signedReference: String
            get() = part.signatureUri

        val media: SoapAttachmentMedia
            get() = part.media

        val transform: SoapSwaTransform
            get() = part.transform

        fun copyTransferDecodedBytes(): ByteArray = part.copyBytes()
    }
}

internal enum class As4AssociationFailure {
    SOAP_AUTHENTICATION,
    MIME_TRANSPORT,
    SOAP_MEDIA_TYPE,
    AS4_ENVELOPE,
    UNSUPPORTED_PAYLOAD,
    MISSING_PART,
    UNBOUND_PART,
    DUPLICATE_PART,
    INVALID_PART,
}

internal sealed interface As4AssociationResult {
    class Authenticated(
        val metadata: XmlAs4UserMessageMetadata,
        parts: List<As4AssociatedPart>,
    ) : As4AssociationResult {
        val parts: List<As4AssociatedPart> = Collections.unmodifiableList(ArrayList(parts))
    }

    data class Rejected(
        val reason: As4AssociationFailure,
        val envelopeReason: XmlAs4UserMessageVerification.Rejected? = null,
        val mimeReason: SoapMultipartFailure? = null,
    ) : As4AssociationResult
}

/** Only the one authenticated SOAP/SwA witness can supply AS4 metadata and payload bytes. */
internal class As4MultipartAssociation(
    private val reader: SoapMultipartReader,
    private val verifier: SoapSwaContentVerification,
    private val membership: SoapAttachmentMembership,
) {
    suspend fun verifyMultipart(
        contentType: String,
        wire: ByteArray,
        expectedCertificate: X509Certificate,
        expectedMedia: Map<String, SoapAttachmentMedia>,
        expectedTarget: String? = null,
    ): As4AssociationResult =
        try {
            val message = reader.read(contentType = contentType, received = wire)
            if (SoapMultipartType.read(contentType).rootMedia != "application/soap+xml") {
                As4AssociationResult.Rejected(As4AssociationFailure.SOAP_MEDIA_TYPE)
            } else {
                verify(
                    xml = message.envelope,
                    expectedCertificate = expectedCertificate,
                    parts = message.attachmentsFor(expectedMedia),
                    expectedTarget = expectedTarget,
                )
            }
        } catch (failure: SoapMultipartException) {
            As4AssociationResult.Rejected(
                reason = As4AssociationFailure.MIME_TRANSPORT,
                mimeReason = failure.reason,
            )
        }

    suspend fun verifyEnvelope(
        xml: String,
        expectedCertificate: X509Certificate,
        expectedTarget: String? = null,
    ): As4AssociationResult =
        verify(
            xml = xml,
            expectedCertificate = expectedCertificate,
            parts = emptyList(),
            expectedTarget = expectedTarget,
        )

    private suspend fun verify(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        expectedTarget: String?,
    ): As4AssociationResult {
        val pinned =
            authenticate(
                xml = xml,
                expectedCertificate = expectedCertificate,
                parts = parts,
                expectedTarget = expectedTarget,
            ) ?: return As4AssociationResult.Rejected(As4AssociationFailure.SOAP_AUTHENTICATION)
        return try {
            associate(pinned)
        } catch (failure: As4MessageRejection) {
            As4AssociationResult.Rejected(
                reason = As4AssociationFailure.AS4_ENVELOPE,
                envelopeReason = failure.reason,
            )
        } catch (_: XmlPayloadReadException) {
            As4AssociationResult.Rejected(
                reason = As4AssociationFailure.AS4_ENVELOPE,
                envelopeReason = XmlAs4UserMessageVerification.Rejected.PAYLOAD_READ_LIMIT,
            )
        }
    }

    private suspend fun authenticate(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        expectedTarget: String?,
    ): SoapSwaAuthenticated? =
        try {
            verifier.authenticatePinnedParts(
                xml = xml,
                expectedCertificate = expectedCertificate,
                parts = parts,
                requirements =
                    SoapSwaRequirements(target = expectedTarget, headers = listOf(AS4_MESSAGING)),
            )
        } catch (_: SignatureOperationException) {
            null
        } catch (_: XmlProcessingException) {
            null
        } catch (_: XmlReferenceException) {
            null
        } catch (_: CanonicalProjectionException) {
            null
        } catch (_: XmlPayloadReadException) {
            null
        } catch (_: SoapAttachmentContentException) {
            null
        } catch (_: SoapAttachmentMembershipException) {
            null
        }

    private suspend fun associate(pinned: SoapSwaAuthenticated): As4AssociationResult {
        val body = pinned.body
        if (body.root.name != SOAP_12_BODY) {
            rejectAs4(XmlAs4UserMessageVerification.Rejected.SOAP_VERSION)
        }
        val message = readAs4Message(pinned.headers.getValue(AS4_MESSAGING))
        val declarations = readPayloadDeclarations(message.payload)
        val children =
            body.root.directElements(
                XmlAs4UserMessageVerification.Rejected.UNSUPPORTED_BODY_CONTENT,
            )
        if (children.size > 1 || children.singleOrNull()?.name == as4Fault) {
            rejectAs4(XmlAs4UserMessageVerification.Rejected.UNSUPPORTED_BODY_CONTENT)
        }
        if (
            bodyReferences(children).isNotEmpty() ||
                declarations.requirements.any {
                    it.kind != XmlAs4PayloadRequirementKind.MIME_CONTENT_ID
                }
        ) {
            return As4AssociationResult.Rejected(As4AssociationFailure.UNSUPPORTED_PAYLOAD)
        }
        if (children.isNotEmpty() && !declarations.hasWholeBody) {
            rejectAs4(XmlAs4UserMessageVerification.Rejected.UNDECLARED_BODY)
        }
        return bindParts(pinned = pinned, metadata = message.metadata, declarations = declarations)
    }

    private fun bindParts(
        pinned: SoapSwaAuthenticated,
        metadata: XmlAs4UserMessageMetadata,
        declarations: PayloadDeclarations,
    ): As4AssociationResult {
        val references = declarations.requirements.map { it.href }
        return try {
            val indexes =
                membership.match(
                    contentIds = pinned.attachments.map { it.contentId },
                    referenceUris = references,
                )
            var index = 0
            val associated =
                declarations.partOrder.map { declaration ->
                    if (declaration == null) {
                        As4AssociatedPart.Body(pinned.body)
                    } else {
                        As4AssociatedPart.Mime(
                            declaration.href,
                            pinned.attachments[indexes[index++]],
                        )
                    }
                }
            As4AssociationResult.Authenticated(metadata = metadata, parts = associated)
        } catch (failure: SoapAttachmentMembershipException) {
            val reason =
                when (failure.reason) {
                    SoapAttachmentMembershipFailure.DUPLICATE_CID_REFERENCE -> {
                        As4AssociationFailure.DUPLICATE_PART
                    }
                    SoapAttachmentMembershipFailure.UNMATCHED_CONTENT_ID -> {
                        if (references.size < pinned.attachments.size) {
                            As4AssociationFailure.UNBOUND_PART
                        } else {
                            As4AssociationFailure.MISSING_PART
                        }
                    }
                    SoapAttachmentMembershipFailure.COUNT_LIMIT,
                    SoapAttachmentMembershipFailure.ID_LENGTH_LIMIT,
                    SoapAttachmentMembershipFailure.INVALID_CONTENT_ID,
                    SoapAttachmentMembershipFailure.INVALID_CID_REFERENCE,
                    SoapAttachmentMembershipFailure.DUPLICATE_CONTENT_ID -> {
                        As4AssociationFailure.INVALID_PART
                    }
                }
            As4AssociationResult.Rejected(reason)
        }
    }
}
