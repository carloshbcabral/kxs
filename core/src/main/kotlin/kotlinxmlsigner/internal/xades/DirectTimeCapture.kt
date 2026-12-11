package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlSignatureTimestampInput
import kotlinxmlsigner.XmlSignatureValidationData
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.MAXIMUM_TIMESTAMP_PROPERTIES
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial
import kotlinxmlsigner.internal.signature.SignatureXadesMaterial
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MISSING_SIGNATURE_TIMESTAMP = "MISSING_SIGNATURE_TIMESTAMP"
private const val SIGNATURE_TIMESTAMP = "SignatureTimeStamp"
private const val UNSIGNED_SIGNATURE_PROPERTIES = "UnsignedSignatureProperties"

internal enum class XadesUnsignedScope {
    BASE_ONLY,
    DIRECT_TIMESTAMP,
    ORDERED_TIMESTAMPS,
    BASELINE_EVIDENCE_VALUES,
    CLASSIC_VALIDATION_REFERENCES,
    CLASSIC_REFERENCE_TIMESTAMPS,
    CLASSIC_LONG_TERM_VALUES,
    CLASSIC_ARCHIVE,
    BASELINE_ARCHIVE,
}

internal sealed interface DirectTimeInput {
    sealed interface Unavailable : DirectTimeInput

    data object NotAssessed : Unavailable

    data class Missing(val reason: DirectTimeAbsence) : Unavailable

    class Captured(
        materials: List<SignatureTimestampMaterial>,
        val signingCertificateDer: ByteArray,
        val directValidationData: XmlSignatureValidationData? = null,
    ) : DirectTimeInput {
        val inputs: List<XmlSignatureTimestampInput> = materials.map(::XmlSignatureTimestampInput)
    }

    data class Rejected(val reason: String) : Unavailable

    data class Unsupported(val reason: String) : Unavailable

    data class ProcessingFailure(val reason: String) : Unavailable
}

internal enum class DirectTimeAbsence {
    UNSIGNED_PROPERTIES_ABSENT,
    UNSIGNED_PROPERTIES_EMPTY,
}

/** Reads the selected direct properties under the same XML signature and work budget. */
internal class DirectTimeCapture(
    private val tree: ProfileSemanticTree,
    private val request: XadesVerificationRequest,
) {
    fun inspect(
        unsigned: XmlNodeKey?,
        read: () -> SignatureXadesMaterial,
    ): DirectTimeInput {
        if (unsigned == null) {
            return DirectTimeInput.Missing(DirectTimeAbsence.UNSIGNED_PROPERTIES_ABSENT)
        }
        return try {
            stamps(unsigned)?.let { capture(it, read) }
                ?: DirectTimeInput.Missing(DirectTimeAbsence.UNSIGNED_PROPERTIES_EMPTY)
        } catch (failure: ProfileSemanticFailure) {
            if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                DirectTimeInput.Unsupported(failure.code)
            } else {
                DirectTimeInput.Rejected(failure.code)
            }
        } catch (failure: SignatureOperationException) {
            when {
                failure.reason == SignatureRejection.UNSUPPORTED_PARAMETERS ||
                    failure.reason == SignatureRejection.UNSUPPORTED_CANONICALIZATION ->
                    DirectTimeInput.Unsupported(failure.reason.name)
                failure.reason == SignatureRejection.MALFORMED_VALUE ||
                    failure.reason == SignatureRejection.STRUCTURE ->
                    DirectTimeInput.Rejected(failure.reason.name)
                else -> DirectTimeInput.ProcessingFailure(failure.reason.name)
            }
        } catch (failure: XmlReferenceException) {
            DirectTimeInput.ProcessingFailure(failure.reason.name)
        } catch (failure: XmlProcessingException) {
            DirectTimeInput.ProcessingFailure(failure.reason.name)
        }
    }

    private fun stamps(unsigned: XmlNodeKey): List<XmlNodeKey>? {
        tree.attributes(unsigned, setOf("Id"))
        val isClassicScope = request.unsignedScope.isClassicEvidence()
        val container = signatureProperties(unsigned, isClassicScope) ?: return null
        tree.attributes(container, setOf("Id"))
        val children = tree.children(container)
        if (children.isEmpty()) semanticReject("EMPTY_UNSIGNED_SIGNATURE_PROPERTIES")
        return when (request.unsignedScope) {
            XadesUnsignedScope.BASELINE_EVIDENCE_VALUES -> baselineEvidenceStamp(tree, children)
            XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES -> classicStamp(children)
            XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS,
            XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES,
            XadesUnsignedScope.CLASSIC_ARCHIVE -> classicXStamps(children)
            XadesUnsignedScope.BASELINE_ARCHIVE ->
                error("Archive-only scope bypasses direct timestamp discovery")
            XadesUnsignedScope.BASE_ONLY,
            XadesUnsignedScope.DIRECT_TIMESTAMP,
            XadesUnsignedScope.ORDERED_TIMESTAMPS -> ordinaryStamps(children)
        }
    }

    private fun classicXStamps(children: List<XmlNodeKey>): List<XmlNodeKey> {
        val stamps = children.filter { tree.named(it, SIGNATURE_TIMESTAMP) }
        if (stamps.size > MAXIMUM_TIMESTAMP_PROPERTIES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        if (stamps.isEmpty()) semanticReject(MISSING_SIGNATURE_TIMESTAMP)
        return stamps
    }

    private fun ordinaryStamps(children: List<XmlNodeKey>): List<XmlNodeKey> {
        if (
            request.unsignedScope == XadesUnsignedScope.ORDERED_TIMESTAMPS &&
                children.size > MAXIMUM_TIMESTAMP_PROPERTIES
        ) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        if (children.any { !tree.named(it, SIGNATURE_TIMESTAMP) }) {
            semanticUnsupported("ADDITIONAL_UNSIGNED_PROPERTY")
        }
        if (request.unsignedScope == XadesUnsignedScope.DIRECT_TIMESTAMP && children.size != 1) {
            semanticUnsupported("MULTIPLE_TIMESTAMP_PROPERTIES")
        }
        return children
    }

    private fun signatureProperties(unsigned: XmlNodeKey, isClassicScope: Boolean): XmlNodeKey? =
        if (isClassicScope) {
            val properties =
                tree.sequence(
                    unsigned,
                    listOf(UNSIGNED_SIGNATURE_PROPERTIES, "UnsignedDataObjectProperties"),
                )
            if (properties.isEmpty()) {
                null
            } else {
                properties.firstOrNull { tree.named(it, UNSIGNED_SIGNATURE_PROPERTIES) }
                    ?: semanticReject(MISSING_SIGNATURE_TIMESTAMP)
            }
        } else {
            tree.sequence(unsigned, listOf(UNSIGNED_SIGNATURE_PROPERTIES)).singleOrNull()
        }

    private fun classicStamp(children: List<XmlNodeKey>): List<XmlNodeKey> {
        var stamp: XmlNodeKey? = null
        for (child in children) {
            when {
                tree.named(child, SIGNATURE_TIMESTAMP) -> {
                    if (stamp != null) semanticUnsupported("MULTIPLE_TIMESTAMP_PROPERTIES")
                    stamp = child
                }

                tree.named(child, "CompleteCertificateRefs") ||
                    tree.named(child, "CompleteRevocationRefs") -> {
                    continue
                }

                else -> {
                    semanticUnsupported("ADDITIONAL_UNSIGNED_PROPERTY")
                }
            }
        }
        return listOf(stamp ?: semanticReject(MISSING_SIGNATURE_TIMESTAMP))
    }

    private fun capture(
        stamps: List<XmlNodeKey>,
        read: () -> SignatureXadesMaterial,
    ): DirectTimeInput {
        for (stamp in stamps) {
            checkDirectTimeTokenForm(
                tree.children(stamp).map { timeTokenPart(tree, it) },
                request.profile,
            )
        }
        val captured = read()
        if (captured.timestamps.size != stamps.size) {
            return DirectTimeInput.ProcessingFailure("TIMESTAMP_SELECTION_DISAGREEMENT")
        }
        return DirectTimeInput.Captured(
            captured.timestamps,
            request.certificateDer,
            captured.directValidationData?.let(::XmlSignatureValidationData),
        )
    }
}

internal fun XadesUnsignedScope.isClassicEvidence(): Boolean =
    this == XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES ||
        this == XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS ||
        this == XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES ||
        this == XadesUnsignedScope.CLASSIC_ARCHIVE

internal fun timeTokenPart(tree: ProfileSemanticTree, key: XmlNodeKey): DirectTimePart =
    when {
        tree.named(
            key = key,
            local = "CanonicalizationMethod",
            namespace = SignatureAlgorithms.NAMESPACE,
        ) -> DirectTimePart.METHOD
        tree.named(key, "EncapsulatedTimeStamp") -> DirectTimePart.ENCAPSULATED
        tree.named(key, "XMLTimeStamp") -> DirectTimePart.XML
        else -> DirectTimePart.OTHER
    }

internal enum class DirectTimePart {
    METHOD,
    ENCAPSULATED,
    XML,
    OTHER,
}

/** Check known order and cardinality before deciding whether a representation can be read. */
internal fun checkDirectTimeTokenForm(parts: List<DirectTimePart>, profile: XmlXadesProfile) {
    if (parts.isEmpty()) semanticReject("EMPTY_SIGNATURE_TIMESTAMP")
    if (parts.lastIndexOf(DirectTimePart.METHOD) > 0) {
        semanticReject("TIMESTAMP_CANONICALIZATION_ORDER_OR_CARDINALITY")
    }
    if (profile == XmlXadesProfile.BASELINE_B_B && parts.first() != DirectTimePart.METHOD) {
        semanticReject("BASELINE_TIMESTAMP_CANONICALIZATION_REQUIRED")
    }
    val count = parts.count { it == DirectTimePart.ENCAPSULATED || it == DirectTimePart.XML }
    if (count > 1 && profile == XmlXadesProfile.BASELINE_B_B) {
        semanticReject("BASELINE_ONE_TOKEN_PER_TIMESTAMP")
    }
    if (DirectTimePart.OTHER in parts) semanticUnsupported("TIMESTAMP_REPRESENTATION")
    if (count == 0) semanticReject("MISSING_TIMESTAMP_TOKEN")
    if (count > 1) semanticUnsupported("CLASSIC_MULTIPLE_TOKENS")
    if (DirectTimePart.XML in parts) semanticUnsupported("TIMESTAMP_REPRESENTATION")
}
