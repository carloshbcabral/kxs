package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicXReferenceTimestamps
import kotlinxmlsigner.XmlClassicXTimestampInput
import kotlinxmlsigner.XmlClassicXTimestampKind
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.XmlXadesTimestampDisposition
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.MAXIMUM_TIMESTAMP_PROPERTIES
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.readSignatureTimestampToken
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val MAXIMUM_CLASSIC_X_INPUT_BYTES = 8_388_608
private const val SIGNATURE_PROPERTIES = "UnsignedSignatureProperties"

/** Builds one input per admitted implicit Classic X property from the existing verified tree. */
internal class ClassicXCapture(
    private val tree: ProfileSemanticTree,
    private val work: SignatureCanonicalWork,
    private val scope: XadesUnsignedScope,
) {
    fun inspect(signature: XmlNodeKey, unsigned: XmlNodeKey?): XmlClassicXReferenceTimestamps {
        if (unsigned == null) return XmlClassicXReferenceTimestamps.Absent
        return try {
            val locations = locate(unsigned)
            if (locations.isEmpty()) {
                XmlClassicXReferenceTimestamps.Absent
            } else {
                XmlClassicXReferenceTimestamps.Captured(locations.map { capture(signature, it) })
            }
        } catch (failure: ProfileSemanticFailure) {
            val disposition =
                if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                    XmlXadesTimestampDisposition.UNSUPPORTED
                } else {
                    XmlXadesTimestampDisposition.REJECTED
                }
            XmlClassicXReferenceTimestamps.NotCaptured(disposition, failure.code)
        } catch (failure: SignatureOperationException) {
            XmlClassicXReferenceTimestamps.NotCaptured(
                failure.reason.classicXDisposition(),
                failure.reason.name,
            )
        } catch (failure: XmlReferenceException) {
            XmlClassicXReferenceTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        } catch (failure: XmlProcessingException) {
            XmlClassicXReferenceTimestamps.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                failure.reason.name,
            )
        }
    }

    private fun locate(unsigned: XmlNodeKey): List<ReferenceStamp> {
        val container = classicSignatureProperties(tree, unsigned) ?: return emptyList()
        val preceding = ArrayList<CoveredProperty>()
        val stamps = ArrayList<ReferenceStamp>()
        for (child in tree.children(container)) {
            when (val kind = property(child)) {
                ClassicProperty.TYPE_1,
                ClassicProperty.TYPE_2 -> {
                    if (stamps.size == MAXIMUM_TIMESTAMP_PROPERTIES) {
                        rejectSignature(SignatureRejection.VALUE_LIMIT)
                    }
                    stamps.add(chooseCoverage(child, kind, preceding))
                }
                ClassicProperty.SIGNATURE_TIMESTAMP,
                ClassicProperty.CERTIFICATE_REFS,
                ClassicProperty.REVOCATION_REFS -> {
                    if (preceding.size >= MAXIMUM_TIMESTAMP_PROPERTIES + 2) {
                        rejectSignature(SignatureRejection.VALUE_LIMIT)
                    }
                    preceding.add(CoveredProperty(child, kind))
                }
                ClassicProperty.VALIDATION_VALUES -> {
                    continue
                }
            }
        }
        return stamps
    }

    private fun property(key: XmlNodeKey): ClassicProperty {
        tree.core.work.selectionVisit()
        val name = tree.core.snapshot.element(key).name
        if (isSeparateProperty(local = name.localName, namespace = name.namespaceUri)) {
            return ClassicProperty.VALIDATION_VALUES
        }
        if (name.namespaceUri != PROFILE_NS) semanticUnsupported("CLASSIC_X_PROPERTY_NAMESPACE")
        return when (name.localName) {
            "SignatureTimeStamp" -> ClassicProperty.SIGNATURE_TIMESTAMP
            "CompleteCertificateRefs" -> ClassicProperty.CERTIFICATE_REFS
            "CompleteRevocationRefs" -> ClassicProperty.REVOCATION_REFS
            "SigAndRefsTimeStamp" -> ClassicProperty.TYPE_1
            "RefsOnlyTimeStamp" -> ClassicProperty.TYPE_2
            else -> semanticUnsupported("CLASSIC_X_UNSIGNED_PROPERTY")
        }
    }

    private fun isSeparateProperty(local: String, namespace: String): Boolean {
        // Values and archive siblings are assessed by their own observations.
        val isValue = local == CLASSIC_CERTIFICATE_VALUES || local == CLASSIC_REVOCATION_VALUES
        val isArchiveSibling = local == ARCHIVE_PROPERTY || local == ARCHIVE_VALIDATION_DATA
        return when (scope) {
            XadesUnsignedScope.CLASSIC_LONG_TERM_VALUES -> isValue
            XadesUnsignedScope.CLASSIC_ARCHIVE ->
                isValue || (namespace == ARCHIVE_NAMESPACE && isArchiveSibling)
            XadesUnsignedScope.BASE_ONLY,
            XadesUnsignedScope.DIRECT_TIMESTAMP,
            XadesUnsignedScope.ORDERED_TIMESTAMPS,
            XadesUnsignedScope.BASELINE_EVIDENCE_VALUES,
            XadesUnsignedScope.BASELINE_ARCHIVE,
            XadesUnsignedScope.CLASSIC_VALIDATION_REFERENCES,
            XadesUnsignedScope.CLASSIC_REFERENCE_TIMESTAMPS -> false
        }
    }

    private fun chooseCoverage(
        stamp: XmlNodeKey,
        type: ClassicProperty,
        preceding: List<CoveredProperty>,
    ): ReferenceStamp {
        if (
            preceding.count { it.property == ClassicProperty.CERTIFICATE_REFS } != 1 ||
                preceding.count { it.property == ClassicProperty.REVOCATION_REFS } != 1
        ) {
            semanticReject("CLASSIC_X_PRECEDING_REFERENCES")
        }
        val isTypeOne = type == ClassicProperty.TYPE_1
        if (isTypeOne && preceding.none { it.property == ClassicProperty.SIGNATURE_TIMESTAMP }) {
            semanticReject("CLASSIC_X_PRECEDING_SIGNATURE_TIMESTAMP")
        }
        val kind =
            if (isTypeOne) {
                XmlClassicXTimestampKind.SIGNATURE_AND_REFERENCES
            } else {
                XmlClassicXTimestampKind.REFERENCES_ONLY
            }
        val coverage = preceding.mapNotNull {
            it.key.takeIf { _ -> isTypeOne || it.property != ClassicProperty.SIGNATURE_TIMESTAMP }
        }
        return ReferenceStamp(stamp, kind, coverage)
    }

    private fun capture(
        signature: XmlNodeKey,
        location: ReferenceStamp,
    ): XmlClassicXTimestampInput {
        tree.attributes(location.stamp, setOf("Id"))
        val parts = tree.children(location.stamp)
        val form = parts.map { timeTokenPart(tree, it) }
        checkDirectTimeTokenForm(form, XmlXadesProfile.CLASSIC_BES)
        val method =
            if (form.first() == DirectTimePart.METHOD) {
                SignatureCanonicalizationParser(tree.core).parse(parts.first())
            } else {
                SignatureCanonicalization(uri = SignatureAlgorithms.C14N10)
            }
        val token = readSignatureTimestampToken(tree.core, parts.last())
        val covered =
            if (location.kind == XmlClassicXTimestampKind.SIGNATURE_AND_REFERENCES) {
                val value = tree.core.elements(signature)[1]
                tree.core.element(value, "SignatureValue")
                listOf(value) + location.coverage
            } else {
                location.coverage
            }
        return XmlClassicXTimestampInput(
            kind = location.kind,
            method = method,
            canonicalInput = canonicalInput(covered, method),
            token = token,
        )
    }

    private fun canonicalInput(
        covered: List<XmlNodeKey>,
        method: SignatureCanonicalization,
    ): ByteArray {
        var total = 0
        val chunks = covered.map { key ->
            val selected =
                XmlNodeSelection.Builder(tree.core.snapshot, tree.core.work)
                    .includeSubtree(key)
                    .build(key)
            val chunk = work.write(selection = selected, method = method, isSignedInfo = false)
            if (chunk.size > MAXIMUM_CLASSIC_X_INPUT_BYTES - total) {
                rejectSignature(SignatureRejection.VALUE_LIMIT)
            }
            total += chunk.size
            chunk
        }
        val exact = ByteArray(total)
        var offset = 0
        for (chunk in chunks) {
            tree.core.work.checkpoint()
            chunk.copyInto(exact, destinationOffset = offset)
            offset += chunk.size
        }
        return exact
    }
}

internal fun classicSignatureProperties(
    tree: ProfileSemanticTree,
    unsigned: XmlNodeKey,
): XmlNodeKey? {
    tree.attributes(unsigned, setOf("Id"))
    val children =
        tree.sequence(unsigned, listOf(SIGNATURE_PROPERTIES, "UnsignedDataObjectProperties"))
    val container = children.firstOrNull { tree.named(it, SIGNATURE_PROPERTIES) }
    if (container != null) tree.attributes(container, setOf("Id"))
    return container
}

private enum class ClassicProperty {
    VALIDATION_VALUES,
    SIGNATURE_TIMESTAMP,
    CERTIFICATE_REFS,
    REVOCATION_REFS,
    TYPE_1,
    TYPE_2,
}

private data class CoveredProperty(val key: XmlNodeKey, val property: ClassicProperty)

private data class ReferenceStamp(
    val stamp: XmlNodeKey,
    val kind: XmlClassicXTimestampKind,
    val coverage: List<XmlNodeKey>,
)

private fun SignatureRejection.classicXDisposition(): XmlXadesTimestampDisposition =
    when {
        this == SignatureRejection.UNSUPPORTED_PARAMETERS ||
            this == SignatureRejection.UNSUPPORTED_CANONICALIZATION ->
            XmlXadesTimestampDisposition.UNSUPPORTED
        this == SignatureRejection.MALFORMED_VALUE || this == SignatureRejection.STRUCTURE ->
            XmlXadesTimestampDisposition.REJECTED
        else -> XmlXadesTimestampDisposition.PROCESSING_FAILURE
    }
