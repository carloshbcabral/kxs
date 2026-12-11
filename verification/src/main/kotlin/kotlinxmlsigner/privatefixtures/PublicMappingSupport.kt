package kotlinxmlsigner.privatefixtures

import java.util.concurrent.CancellationException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureFailureDomain
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping

internal class MappingCase(val id: String, val verify: () -> Unit) {
    // MP/MS/MC diagnostic boundary retains a real per-case FAIL, never a passing fallback.
    // CE is rethrown first and fatal Error escapes. Review if reused outside this exact runner.
    @Suppress("TooGenericExceptionCaught")
    fun evaluate(): MappingResult =
        try {
            verify()
            MappingResult(id = id, error = null)
        } catch (exception: CancellationException) {
            throw exception
        } catch (exception: RuntimeException) {
            MappingResult(id = id, error = exception)
        }
}

internal data class MappingResult(val id: String, val error: RuntimeException?)

internal fun signatureCase(
    id: String,
    input: SignatureRejection,
    expected: XmlSignatureRejection,
): MappingCase =
    MappingCase(id = id) {
        val actual = SignaturePublicMapping.failure(SignatureFailure.Shape(input))
        check(actual is XmlSignatureFailure.Signature)
        check(actual.domain == XmlSignatureFailureDomain.SIGNATURE && actual.reason == expected)
    }

internal fun referenceFailureCase(
    id: String,
    input: XmlReferenceRejection,
    expected: XmlSignatureReferenceRejection,
): MappingCase =
    MappingCase(id = id) {
        val actual = SignaturePublicMapping.failure(SignatureFailure.Reference(input))
        check(actual is XmlSignatureFailure.Reference)
        check(actual.domain == XmlSignatureFailureDomain.REFERENCE && actual.reason == expected)
    }

internal fun receiptCase(
    id: String,
    input: CanonicalProjectionRejection,
    expected: XmlSignatureReceiptRejection,
): MappingCase =
    MappingCase(id = id) {
        val actual = SignaturePublicMapping.failure(SignatureFailure.Projection(input))
        check(actual is XmlSignatureFailure.Receipt)
        check(actual.domain == XmlSignatureFailureDomain.RECEIPT && actual.reason == expected)
    }

internal fun stateCase(
    id: String,
    input: SignatureCheckState,
    expected: XmlSignatureCheckState,
): MappingCase =
    MappingCase(id = id) {
        check(SignaturePublicMapping.state(input) == expected)
    }

internal fun xmlCase(id: String, input: XmlRejection, expected: XmlRejection): MappingCase =
    MappingCase(id = id) {
        val actual = SignaturePublicMapping.failure(SignatureFailure.Xml(input))
        check(actual is XmlSignatureFailure.Xml)
        check(actual.domain == XmlSignatureFailureDomain.XML && actual.reason === expected)
    }

// Deliberate forbidden mutation of an owned prefix set; retain type check, clear and UOE assertion.
// Review if this helper is reused for data conversion rather than an immutability rejection test.
@Suppress("DontDowncastCollectionTypes")
internal fun checkMappingUnmodifiable(prefixes: Set<String>) {
    if (prefixes is MutableSet<*>) {
        var isRejected = false
        try {
            prefixes.clear()
        } catch (_: UnsupportedOperationException) {
            isRejected = true
        }
        check(isRejected)
    }
}
