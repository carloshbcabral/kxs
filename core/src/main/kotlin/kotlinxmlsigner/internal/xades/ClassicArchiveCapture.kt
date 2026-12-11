package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicArchiveTimestamp
import kotlinxmlsigner.XmlClassicArchiveTimestamps
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.XmlXadesTimestampDisposition
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.MAXIMUM_TIMESTAMP_PROPERTIES
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTimestampMaterial
import kotlinxmlsigner.internal.signature.readSignatureTimestampToken
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val ARCHIVE_NAMESPACE = "http://uri.etsi.org/01903/v1.4.1#"
internal const val ARCHIVE_PROPERTY = "ArchiveTimeStamp"
internal const val ARCHIVE_VALIDATION_DATA = "TimeStampValidationData"

/** Reconstructs the implicit ETSI TS 101 903 § 8.2.1 inputs from the admitted snapshot. */
internal class ClassicArchiveCapture(
    private val tree: ProfileSemanticTree,
    private val work: SignatureCanonicalWork,
) {
    fun inspect(
        verified: SignatureEngineResult,
        unsigned: XmlNodeKey?,
    ): XmlClassicArchiveTimestamps {
        if (unsigned == null) return XmlClassicArchiveTimestamps.Absent
        return try {
            val stamps = readStamps(verified, unsigned)
            if (stamps.isEmpty()) {
                XmlClassicArchiveTimestamps.Absent
            } else {
                XmlClassicArchiveTimestamps.Captured(stamps)
            }
        } catch (failure: ProfileSemanticFailure) {
            val disposition =
                if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                    XmlXadesTimestampDisposition.UNSUPPORTED
                } else {
                    XmlXadesTimestampDisposition.REJECTED
                }
            XmlClassicArchiveTimestamps.NotCaptured(disposition, failure.code)
        } catch (failure: SignatureOperationException) {
            val disposition =
                when {
                    failure.reason == SignatureRejection.UNSUPPORTED_PARAMETERS ||
                        failure.reason == SignatureRejection.UNSUPPORTED_CANONICALIZATION ->
                        XmlXadesTimestampDisposition.UNSUPPORTED
                    failure.reason == SignatureRejection.MALFORMED_VALUE ||
                        failure.reason == SignatureRejection.STRUCTURE ->
                        XmlXadesTimestampDisposition.REJECTED
                    else -> XmlXadesTimestampDisposition.PROCESSING_FAILURE
                }
            XmlClassicArchiveTimestamps.NotCaptured(disposition, failure.reason.name)
        } catch (failure: XmlReferenceException) {
            XmlClassicArchiveTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        } catch (failure: XmlProcessingException) {
            XmlClassicArchiveTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        }
    }

    private fun readStamps(
        verified: SignatureEngineResult,
        unsigned: XmlNodeKey,
    ): List<XmlClassicArchiveTimestamp> {
        val container = classicSignatureProperties(tree, unsigned) ?: return emptyList()
        val properties = tree.children(container)
        val indices =
            properties.indices.filter { index ->
                val key = properties[index]
                if (tree.named(key, ARCHIVE_PROPERTY)) {
                    semanticUnsupported("LEGACY_ARCHIVE_TIMESTAMP")
                }
                tree.named(key = key, local = ARCHIVE_PROPERTY, namespace = ARCHIVE_NAMESPACE)
            }
        if (indices.size > MAXIMUM_TIMESTAMP_PROPERTIES) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return if (indices.isEmpty()) {
            emptyList()
        } else {
            val input =
                ImplicitArchiveInput(
                    tree = tree,
                    work = work,
                    verified = verified,
                    unsigned = unsigned,
                )
            indices.map { index ->
                val earlier = properties.subList(fromIndex = 0, toIndex = index)
                capture(stamp = properties[index], earlier = earlier, input = input)
            }
        }
    }

    private fun capture(
        stamp: XmlNodeKey,
        earlier: List<XmlNodeKey>,
        input: ImplicitArchiveInput,
    ): XmlClassicArchiveTimestamp {
        val id = tree.attributes(stamp, setOf("Id"))["Id"]
        val parts = tree.children(stamp)
        val form = parts.map { timeTokenPart(tree, it) }
        checkDirectTimeTokenForm(form, XmlXadesProfile.CLASSIC_BES)
        val method =
            if (form.first() == DirectTimePart.METHOD) {
                SignatureCanonicalizationParser(tree.core).parse(parts.first())
            } else {
                SignatureCanonicalization(uri = SignatureAlgorithms.C14N10)
            }
        val token = readSignatureTimestampToken(tree.core, parts.last())
        val material =
            SignatureTimestampMaterial(
                method = method,
                input = input.read(earlier, method),
                tokens = listOf(token),
                validationData = null,
            )
        return XmlClassicArchiveTimestamp(
            propertyId = id,
            material = material,
            coveredUnsignedProperties = input.coveredNames(earlier),
        )
    }
}
