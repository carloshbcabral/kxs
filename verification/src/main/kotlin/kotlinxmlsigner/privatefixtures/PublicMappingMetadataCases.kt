package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlParsedReference
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind
import kotlinxmlsigner.internal.xml.XmlSnapshotOwner

private const val MAPPING_PREFIX_VALUE: String = "p"
private const val MAPPING_DEFAULT_PREFIX: String = "#default"
private const val MAPPING_INVALID_REFERENCE_INDEX: Int = 3
private const val MAPPING_PREFIX_REFERENCE_INDEX: Int = 4

internal fun mappingMetadataCases(): List<MappingCase> =
    listOf(
        MappingCase(id = "MS001", verify = ::validReference),
        MappingCase(id = "MS002", verify = ::invalidDigestReference),
        MappingCase(id = "MS003", verify = ::unevaluatedReference),
        MappingCase(id = "MS004", verify = ::referenceMethodAndFailure),
        MappingCase(id = "MS005", verify = ::inclusiveNullPrefixes),
        MappingCase(id = "MS006", verify = ::exclusiveEmptyPrefixes),
        MappingCase(id = "MS007", verify = ::canonicalPrefixOwnership),
        MappingCase(id = "MS008", verify = ::referencePrefixOwnership),
        MappingCase(id = "MS009", verify = ::negativeReferenceIndex),
    )

/** Inactive source descriptor only; mapping must not parse, resolve or inspect this key. */
private fun syntheticReference(): SignatureReference =
    SignatureReference(
        element =
            XmlNodeKey.create(
                owner = XmlSnapshotOwner(),
                ordinal = 0,
                kind = XmlSnapshotNodeKind.ELEMENT,
            ),
        uri = "#payload",
        parsed = XmlParsedReference(form = XmlReferenceForm.SHORTHAND, targetId = "payload"),
        type = null,
        transforms = emptyList(),
        digestValue = ByteArray(SignatureAlgorithms.SHA256_BYTES),
    )

private fun validReference() {
    val actual =
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.VALID,
                ),
            index = 0,
        )
    check(actual.index == 0 && actual.state == XmlSignatureCheckState.VALID)
    check(actual.canonicalization == null && actual.failure == null)
}

private fun invalidDigestReference() {
    val actual =
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.INVALID,
                ),
            index = MAPPING_INVALID_REFERENCE_INDEX,
        )
    check(
        actual.index == MAPPING_INVALID_REFERENCE_INDEX &&
            actual.state == XmlSignatureCheckState.INVALID,
    )
    check(actual.canonicalization == null && actual.failure == null)
}

private fun unevaluatedReference() {
    val actual =
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.NOT_EVALUATED,
                    failure =
                        SignatureFailure.Reference(XmlReferenceRejection.UNRESOLVED_REFERENCE),
                ),
            index = 1,
        )
    check(actual.index == 1 && actual.state == XmlSignatureCheckState.NOT_EVALUATED)
    check(actual.canonicalization == null)
    val failure = actual.failure
    check(failure is XmlSignatureFailure.Reference)
    check(failure.reason == XmlSignatureReferenceRejection.UNRESOLVED_REFERENCE)
}

private fun referenceMethodAndFailure() {
    val actual =
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.NOT_EVALUATED,
                    canonicalization =
                        SignatureCanonicalization(
                            uri = SignatureAlgorithms.EXCLUSIVE_COMMENTS,
                            inclusivePrefixes = emptySet(),
                        ),
                    failure = SignatureFailure.Projection(CanonicalProjectionRejection.TEXT_LIMIT),
                ),
            index = 2,
        )
    check(actual.index == 2 && actual.state == XmlSignatureCheckState.NOT_EVALUATED)
    val method = actual.canonicalization
    check(method != null && method.uri == SignatureAlgorithms.EXCLUSIVE_COMMENTS)
    check(method.inclusiveNamespacePrefixes == emptySet<String>())
    val failure = actual.failure
    check(failure is XmlSignatureFailure.Receipt)
    check(failure.reason == XmlSignatureReceiptRejection.TEXT_LIMIT)
}

private fun inclusiveNullPrefixes() {
    val actual =
        SignaturePublicMapping.canonicalization(
            SignatureCanonicalization(uri = SignatureAlgorithms.C14N11_COMMENTS),
        )
    check(actual.uri == SignatureAlgorithms.C14N11_COMMENTS)
    check(actual.inclusiveNamespacePrefixes == null)
}

private fun exclusiveEmptyPrefixes() {
    val actual =
        SignaturePublicMapping.canonicalization(
            SignatureCanonicalization(
                uri = SignatureAlgorithms.EXCLUSIVE,
                inclusivePrefixes = emptySet(),
            ),
        )
    check(actual.uri == SignatureAlgorithms.EXCLUSIVE)
    val prefixes = actual.inclusiveNamespacePrefixes
    check(prefixes != null && prefixes.isEmpty())
}

private fun canonicalPrefixOwnership() {
    val input = linkedSetOf(MAPPING_PREFIX_VALUE, MAPPING_DEFAULT_PREFIX)
    val actual =
        SignaturePublicMapping.canonicalization(
            SignatureCanonicalization(
                uri = SignatureAlgorithms.EXCLUSIVE,
                inclusivePrefixes = input,
            ),
        )
    input.clear()
    input.add("changed")
    val prefixes = actual.inclusiveNamespacePrefixes
    check(
        actual.uri == SignatureAlgorithms.EXCLUSIVE &&
            prefixes == setOf(MAPPING_PREFIX_VALUE, MAPPING_DEFAULT_PREFIX),
    )
    checkMappingUnmodifiable(prefixes)
    check(prefixes == setOf(MAPPING_PREFIX_VALUE, MAPPING_DEFAULT_PREFIX))
}

private fun referencePrefixOwnership() {
    val input = linkedSetOf("q")
    val actual =
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.VALID,
                    canonicalization =
                        SignatureCanonicalization(
                            uri = SignatureAlgorithms.EXCLUSIVE,
                            inclusivePrefixes = input,
                        ),
                ),
            index = MAPPING_PREFIX_REFERENCE_INDEX,
        )
    input.clear()
    val method = actual.canonicalization
    check(
        actual.index == MAPPING_PREFIX_REFERENCE_INDEX &&
            actual.state == XmlSignatureCheckState.VALID &&
            actual.failure == null,
    )
    check(method != null && method.uri == SignatureAlgorithms.EXCLUSIVE)
    check(method.inclusiveNamespacePrefixes == setOf("q"))
}

private fun negativeReferenceIndex() {
    var isRejected = false
    try {
        SignaturePublicMapping.reference(
            value =
                SignatureReferenceCheck(
                    reference = syntheticReference(),
                    state = SignatureCheckState.VALID,
                ),
            index = -1,
        )
    } catch (exception: IllegalArgumentException) {
        check(exception.cause == null && exception.suppressed.isEmpty())
        isRejected = true
    }
    check(isRejected)
}
