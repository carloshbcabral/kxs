package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlBaselineArchiveTimestamp
import kotlinxmlsigner.XmlBaselineArchiveTimestamps
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.XmlXadesTimestampDisposition
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.MAXIMUM_TIMESTAMP_PROPERTIES
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial
import kotlinxmlsigner.internal.signature.TimestampValidationDataParser
import kotlinxmlsigner.internal.signature.readSignatureTimestampToken
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val SIGNATURE_STAMP = "SignatureTimeStamp"
private const val CERTIFICATE_VALUES = "CertificateValues"
private const val REVOCATION_VALUES = "RevocationValues"
private const val MAXIMUM_DIRECT_PROPERTIES = 4 * MAXIMUM_TIMESTAMP_PROPERTIES + 2
private const val MAXIMUM_ARCHIVE_TOKENS = MAXIMUM_TIMESTAMP_PROPERTIES

/** EN 319 132-1 § 5.5.2.3 direct, same-parent archive inspection. */
internal class BaselineArchiveCapture(
    private val tree: ProfileSemanticTree,
    private val work: SignatureCanonicalWork,
) {
    fun inspect(
        verified: SignatureEngineResult,
        unsigned: XmlNodeKey?,
    ): XmlBaselineArchiveTimestamps {
        if (unsigned == null) return XmlBaselineArchiveTimestamps.Absent
        return try {
            val stamps = capture(verified, unsigned)
            if (stamps.isEmpty()) {
                XmlBaselineArchiveTimestamps.Absent
            } else {
                XmlBaselineArchiveTimestamps.Captured(stamps)
            }
        } catch (failure: ProfileSemanticFailure) {
            val disposition =
                if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                    XmlXadesTimestampDisposition.UNSUPPORTED
                } else {
                    XmlXadesTimestampDisposition.REJECTED
                }
            XmlBaselineArchiveTimestamps.NotCaptured(disposition, failure.code)
        } catch (failure: SignatureOperationException) {
            XmlBaselineArchiveTimestamps.NotCaptured(
                disposition = archiveRejectionDisposition(failure.reason),
                reasonCode = failure.reason.name,
            )
        } catch (failure: XmlReferenceException) {
            XmlBaselineArchiveTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        } catch (failure: XmlProcessingException) {
            XmlBaselineArchiveTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        }
    }

    private fun capture(
        verified: SignatureEngineResult,
        unsigned: XmlNodeKey,
    ): List<XmlBaselineArchiveTimestamp> {
        tree.attributes(unsigned, setOf("Id"))
        val container =
            tree.sequence(unsigned, listOf("UnsignedSignatureProperties")).singleOrNull()
                ?: return emptyList()
        tree.attributes(container, setOf("Id"))
        val properties = tree.core.boundedElements(container, MAXIMUM_DIRECT_PROPERTIES)
        val archivePositions = locate(properties)
        return if (archivePositions.isEmpty()) {
            emptyList()
        } else {
            captureArchives(
                verified = verified,
                unsigned = unsigned,
                properties = properties,
                archivePositions = archivePositions,
            )
        }
    }

    private fun captureArchives(
        verified: SignatureEngineResult,
        unsigned: XmlNodeKey,
        properties: List<XmlNodeKey>,
        archivePositions: List<Int>,
    ): List<XmlBaselineArchiveTimestamp> {
        val input =
            ImplicitArchiveInput(tree = tree, work = work, verified = verified, unsigned = unsigned)
        val evidence = TimestampValidationDataParser(tree.core)
        var remainingTokens = MAXIMUM_ARCHIVE_TOKENS
        return archivePositions.map { index ->
            val key = properties[index]
            val id = tree.attributes(key, setOf("Id"))["Id"]
            val parts = tree.core.boundedElements(key, remainingTokens + 1)
            val methodNode = parts.firstOrNull() ?: semanticReject("EMPTY_ARCHIVE_TIMESTAMP")
            if (
                !tree.named(
                    key = methodNode,
                    local = "CanonicalizationMethod",
                    namespace = SignatureAlgorithms.NAMESPACE,
                )
            ) {
                semanticReject("BASELINE_ARCHIVE_CANONICALIZATION_REQUIRED")
            }
            val method = SignatureCanonicalizationParser(tree.core).parse(methodNode)
            val tokens = parts.drop(1)
            if (tokens.isEmpty()) semanticReject("MISSING_ARCHIVE_TIMESTAMP_TOKEN")
            if (tokens.size > remainingTokens) rejectSignature(SignatureRejection.VALUE_LIMIT)
            remainingTokens -= tokens.size
            val decoded = tokens.map { readSignatureTimestampToken(tree.core, it) }
            val following = properties.getOrNull(index + 1)?.let(evidence::read)
            val prefix = properties.subList(fromIndex = 0, toIndex = index)
            XmlBaselineArchiveTimestamp(
                propertyId = id,
                material =
                    SignatureTimestampMaterial(
                        method = method,
                        input = input.read(prefix, method),
                        tokens = decoded,
                        validationData = following,
                    ),
                coveredUnsignedProperties = input.coveredNames(prefix),
            )
        }
    }

    private fun locate(properties: List<XmlNodeKey>): List<Int> {
        val archives = ArrayList<Int>()
        var hasPrecedingTimestamp = false
        var signatureTimestamps = 0
        val directValues = HashSet<String>()
        properties.forEachIndexed { index, key ->
            tree.core.work.selectionVisit()
            val name = tree.core.snapshot.element(key).name
            when {
                name.localName == ARCHIVE_PROPERTY -> {
                    validateArchivePosition(name.namespaceUri, signatureTimestamps, archives.size)
                    archives.add(index)
                    hasPrecedingTimestamp = true
                }
                name.namespaceUri == PROFILE_NS && name.localName == SIGNATURE_STAMP -> {
                    validatePriorSignatureStamp(key, archives.isNotEmpty(), signatureTimestamps)
                    signatureTimestamps++
                    hasPrecedingTimestamp = true
                }
                name.namespaceUri == ARCHIVE_NAMESPACE &&
                    name.localName == ARCHIVE_VALIDATION_DATA -> {
                    if (!hasPrecedingTimestamp) {
                        semanticReject("TIMESTAMP_VALIDATION_DATA_NOT_ADJACENT")
                    }
                    hasPrecedingTimestamp = false
                }
                name.namespaceUri == PROFILE_NS &&
                    (name.localName == CERTIFICATE_VALUES ||
                        name.localName == REVOCATION_VALUES) -> {
                    if (!directValues.add(name.localName)) {
                        semanticReject("DUPLICATE_BASELINE_DIRECT_VALIDATION_VALUES")
                    }
                    hasPrecedingTimestamp = false
                }
                else -> {
                    semanticUnsupported("BASELINE_ARCHIVE_UNSIGNED_PROPERTY")
                }
            }
        }
        return archives
    }

    private fun validateArchivePosition(
        namespaceUri: String,
        signatureTimestamps: Int,
        archives: Int,
    ) {
        if (namespaceUri != ARCHIVE_NAMESPACE) {
            semanticUnsupported("BASELINE_ARCHIVE_NAMESPACE")
        }
        if (signatureTimestamps == 0) {
            semanticReject("BASELINE_ARCHIVE_REQUIRES_PRIOR_SIGNATURE_TIMESTAMP")
        }
        if (archives == MAXIMUM_TIMESTAMP_PROPERTIES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
    }

    private fun validatePriorSignatureStamp(
        stamp: XmlNodeKey,
        archiveSeen: Boolean,
        signatureTimestamps: Int,
    ) {
        if (archiveSeen) {
            semanticUnsupported("SIGNATURE_TIMESTAMP_AFTER_ARCHIVE")
        }
        if (signatureTimestamps == MAXIMUM_TIMESTAMP_PROPERTIES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        tree.attributes(stamp, setOf("Id"))
        val parts = tree.core.boundedElements(stamp, 2)
        checkDirectTimeTokenForm(
            parts.map { timeTokenPart(tree, it) },
            XmlXadesProfile.BASELINE_B_B,
        )
        SignatureCanonicalizationParser(tree.core).parse(parts.first())
        readSignatureTimestampToken(tree.core, parts.last())
    }
}

private fun archiveRejectionDisposition(reason: SignatureRejection): XmlXadesTimestampDisposition =
    when (reason) {
        SignatureRejection.UNSUPPORTED_PARAMETERS,
        SignatureRejection.UNSUPPORTED_CANONICALIZATION -> XmlXadesTimestampDisposition.UNSUPPORTED
        SignatureRejection.MALFORMED_VALUE,
        SignatureRejection.STRUCTURE -> XmlXadesTimestampDisposition.REJECTED
        SignatureRejection.SIGNATURE_SELECTION,
        SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
        SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM,
        SignatureRejection.UNSUPPORTED_TRANSFORM,
        SignatureRejection.UNSUPPORTED_MANIFEST,
        SignatureRejection.DIGEST_ENCODING,
        SignatureRejection.SIGNATURE_ENCODING,
        SignatureRejection.VALUE_LIMIT,
        SignatureRejection.REFERENCE_COUNT_LIMIT,
        SignatureRejection.TRANSFORM_COUNT_LIMIT,
        SignatureRejection.SIGNED_INFO_LIMIT,
        SignatureRejection.REFERENCE_BYTES_LIMIT,
        SignatureRejection.CANONICAL_BYTES_LIMIT,
        SignatureRejection.KEY_TYPE,
        SignatureRejection.KEY_SIZE,
        SignatureRejection.SIGNATURE_WIDTH,
        SignatureRejection.SIGNATURE_PROCESSING_FAILURE,
        SignatureRejection.ALGORITHM_UNAVAILABLE,
        SignatureRejection.KEY_UNUSABLE,
        SignatureRejection.PROVIDER_FAILURE,
        SignatureRejection.RESOURCE_BYTES_LIMIT,
        SignatureRejection.RESOURCE_DIGEST_BYTES_LIMIT,
        SignatureRejection.RESOURCE_RESOLVER_CALL_LIMIT,
        SignatureRejection.RESOURCE_RESOLUTION_FAILURE,
        SignatureRejection.SIGNING_CERTIFICATE_MISMATCH ->
            XmlXadesTimestampDisposition.PROCESSING_FAILURE
    }
