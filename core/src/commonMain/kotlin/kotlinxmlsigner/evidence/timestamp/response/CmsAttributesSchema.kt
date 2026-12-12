package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Set
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

internal const val CONTENT_TYPE_ATTRIBUTE: String = "1.2.840.113549.1.9.3"
internal const val MESSAGE_DIGEST_ATTRIBUTE: String = "1.2.840.113549.1.9.4"
internal const val SIGNING_TIME_ATTRIBUTE: String = "1.2.840.113549.1.9.5"
internal const val ESS_V2_ATTRIBUTE: String = "1.2.840.113549.1.9.16.2.47"
internal const val ESS_V1_ATTRIBUTE: String = "1.2.840.113549.1.9.16.2.12"
internal const val ALGORITHM_PROTECTION_ATTRIBUTE: String = "1.2.840.113549.1.9.52"

internal data class ParsedAttributes(val signatureInput: ByteArray, val ess: EssBinding)

internal object CmsAttributesSchema {
    fun read(
        signer: CmsSigner,
        content: ByteArray,
        operation: ResponseOperation,
    ): ParsedAttributes {
        val container =
            ResponseDer.structure(signer.attributes, ResponseDer.context(0uL, isConstructed = true))
        ResponseDer.sorted(container, TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        val limits = operation.limits.attributes
        if (container.children.size > limits.maxSignedAttributes) {
            rejectResponse(TimestampResponseRejection.ATTRIBUTE_LIMIT)
        }
        val attributes = collect(container.children, operation)
        val contentType = required(attributes, CONTENT_TYPE_ATTRIBUTE)
        if (ResponseDer.oid(contentType) != TST_INFO_OID) {
            rejectResponse(TimestampResponseRejection.CONTENT_TYPE_MISMATCH)
        }
        val messageDigest =
            ResponseDer.octets(
                required(attributes, MESSAGE_DIGEST_ATTRIBUTE),
                signer.digest.digestLength,
                TimestampResponseRejection.CONTENT_DIGEST_MISMATCH,
            )
        val actual = digest(operation, signer, content)
        if (!matches(expected = messageDigest, actual = actual)) {
            rejectResponse(TimestampResponseRejection.CONTENT_DIGEST_MISMATCH)
        }
        attributes[SIGNING_TIME_ATTRIBUTE]?.let { CmsOptionalAttributes.signingTime(it) }
        attributes[ALGORITHM_PROTECTION_ATTRIBUTE]?.let {
            CmsOptionalAttributes.protection(it, signer)
        }
        val ess = EssBindingSchema.read(required(attributes, ESS_V2_ATTRIBUTE))
        val signatureInput =
            responseNative(TimestampResponseRejection.INVALID_DER) { Asn1Set(container.children) }
        return ParsedAttributes(
            ResponseDer.encoded(
                signatureInput,
                operation.limits.maxTokenBytes,
                TimestampResponseRejection.TOKEN_LIMIT,
            ),
            ess,
        )
    }

    private fun digest(
        operation: ResponseOperation,
        signer: CmsSigner,
        content: ByteArray,
    ): ByteArray =
        try {
            operation.digests.digest(ResponseAlgorithms.sha2(signer.digest), content)
        } catch (failure: SignatureOperationException) {
            if (failure.reason == SignatureRejection.ALGORITHM_UNAVAILABLE) {
                rejectResponse(TimestampResponseRejection.UNSUPPORTED_ALGORITHM)
            }
            rejectResponse(TimestampResponseRejection.PROVIDER_FAILURE)
        }

    private fun matches(expected: ByteArray, actual: ByteArray): Boolean {
        if (expected.size != actual.size) return false
        var difference = 0
        for (index in actual.indices) {
            difference = difference or (actual[index].toInt() xor expected[index].toInt())
        }
        return difference == 0
    }

    private fun collect(
        elements: List<Asn1Element>,
        operation: ResponseOperation,
    ): Map<String, Asn1Element> {
        val attributes = mutableMapOf<String, Asn1Element>()
        for (element in elements) {
            operation.checkpoint()
            val fields = ResponseDer.sequence(element)
            if (fields.size != 2) {
                rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
            }
            val oid = ResponseDer.oid(fields.first())
            val values =
                responseNative(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES) {
                    fields.last().asSet().children
                }
            if (values.size > operation.limits.attributes.maxAttributeValues) {
                rejectResponse(TimestampResponseRejection.ATTRIBUTE_LIMIT)
            }
            if (values.size != 1 || attributes.put(oid, values.first()) != null) {
                rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
            }
            supported(oid)
        }
        return attributes
    }

    private fun required(attributes: Map<String, Asn1Element>, oid: String): Asn1Element =
        attributes[oid] ?: rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)

    private fun supported(oid: String) {
        when (oid) {
            CONTENT_TYPE_ATTRIBUTE,
            MESSAGE_DIGEST_ATTRIBUTE,
            SIGNING_TIME_ATTRIBUTE,
            ESS_V2_ATTRIBUTE,
            ALGORITHM_PROTECTION_ATTRIBUTE -> Unit
            ESS_V1_ATTRIBUTE -> rejectResponse(TimestampResponseRejection.UNSUPPORTED_ESS)
            else -> rejectResponse(TimestampResponseRejection.UNSUPPORTED_SIGNED_ATTRIBUTE)
        }
    }
}
