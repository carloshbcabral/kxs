package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

private const val CMS_VERSION: Int = 3
private const val CMS_FIELDS: Int = 6
private const val SIGNER_FIELDS: Int = 6
private const val SIGNATURE_BYTES: Int = 1024
private const val CMS_MANDATORY_FIELDS: Int = 4
private const val SIGNER_ATTRIBUTES_INDEX: Int = 3
private const val SIGNER_ALGORITHM_INDEX: Int = 4
private const val SIGNER_SIGNATURE_INDEX: Int = 5

internal object CmsEnvelopeSchema {
    fun read(token: Asn1Element, operation: ResponseOperation): CmsEnvelope {
        val contentInfo = ResponseDer.sequence(token)
        if (contentInfo.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        if (ResponseDer.oid(contentInfo.first()) != SIGNED_DATA_OID) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_CONTENT_TYPE)
        }
        val wrapper =
            ResponseDer.structure(
                contentInfo.last(),
                ResponseDer.context(0uL, isConstructed = true),
            )
        val fields = ResponseDer.sequence(ResponseDer.single(wrapper.children))
        if (fields.size !in CMS_MANDATORY_FIELDS..CMS_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        ResponseAlgorithms.version(fields.first(), CMS_VERSION)
        val digests = digests(fields[1])
        val content = content(fields[2], operation.limits)
        var index = 3
        val isCertificatesPresent =
            fields[index].tag == ResponseDer.context(0uL, isConstructed = true)
        val certificates =
            if (isCertificatesPresent) certificates(fields[index++], operation) else emptyList()
        if (fields.getOrNull(index)?.tag == ResponseDer.context(1uL, isConstructed = true)) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_REVOCATION_INFO)
        }
        if (index != fields.lastIndex) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val signers =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) {
                fields[index].asSet().children
            }
        if (signers.size != 1) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_SIGNER_COUNT)
        }
        val signer = signer(signers.first())
        if (signer.digest !in digests) {
            rejectResponse(TimestampResponseRejection.ALGORITHM_MISMATCH)
        }
        return CmsEnvelope(
            content = content,
            certificates = certificates,
            isCertificatesPresent = isCertificatesPresent,
            signer = signer,
        )
    }

    private fun digests(element: Asn1Element): Set<TimestampDigestAlgorithm> {
        val children =
            responseNative(TimestampResponseRejection.INVALID_RESPONSE) { element.asSet().children }
        if (children.isEmpty()) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val result = mutableSetOf<TimestampDigestAlgorithm>()
        for (child in children) {
            if (!result.add(ResponseAlgorithms.digest(child))) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
        }
        return result
    }

    private fun content(element: Asn1Element, limits: TimestampResponseLimits): ByteArray {
        val fields = ResponseDer.sequence(element)
        if (fields.size != 2) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        if (ResponseDer.oid(fields.first()) != TST_INFO_OID) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_CONTENT_TYPE)
        }
        val wrapper =
            ResponseDer.structure(fields.last(), ResponseDer.context(0uL, isConstructed = true))
        return ResponseDer.octets(
            ResponseDer.single(wrapper.children),
            limits.maxTstInfoBytes,
            TimestampResponseRejection.TSTINFO_LIMIT,
        )
    }

    private fun certificates(element: Asn1Element, operation: ResponseOperation): List<ByteArray> {
        val container =
            ResponseDer.structure(element, ResponseDer.context(0uL, isConstructed = true))
        ResponseDer.sorted(container)
        val limits = operation.limits.certificates
        if (container.children.size + operation.certificates.size > limits.maxCertificates) {
            rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
        }
        var total = operation.certificates.sumOf { it.size.toLong() }
        for (child in container.children) {
            operation.checkpoint()
            if (child.tag != Asn1Element.Tag.SEQUENCE) {
                rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
            if (child.overallLengthLong > limits.maxCertificateBytes) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
            total += child.overallLengthLong
            if (total > limits.maxTotalCertificateBytes) {
                rejectResponse(TimestampResponseRejection.CERTIFICATE_LIMIT)
            }
        }
        return container.children.map { child ->
            operation.checkpoint()
            operation.budget?.admitCertificate(child.overallLengthLong.toInt())
            ResponseDer.encoded(
                child,
                limits.maxCertificateBytes,
                TimestampResponseRejection.CERTIFICATE_LIMIT,
            )
        }
    }

    private fun signer(element: Asn1Element): CmsSigner {
        val fields = ResponseDer.sequence(element)
        if (
            fields.size == SIGNER_FIELDS + 1 &&
                fields.last().tag == ResponseDer.context(1uL, isConstructed = true)
        ) {
            rejectResponse(TimestampResponseRejection.UNSUPPORTED_UNSIGNED_ATTRIBUTES)
        }
        if (
            fields.size == SIGNER_FIELDS - 1 &&
                fields[SIGNER_ATTRIBUTES_INDEX].tag == Asn1Element.Tag.SEQUENCE
        ) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        if (fields.size != SIGNER_FIELDS) {
            rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
        }
        val sid = fields[1]
        val version =
            when (sid.tag) {
                Asn1Element.Tag.SEQUENCE -> 1
                ResponseDer.context(0uL, isConstructed = false) -> CMS_VERSION
                else -> rejectResponse(TimestampResponseRejection.INVALID_RESPONSE)
            }
        ResponseAlgorithms.version(fields.first(), version)
        if (fields[SIGNER_ATTRIBUTES_INDEX].tag != ResponseDer.context(0uL, isConstructed = true)) {
            rejectResponse(TimestampResponseRejection.INVALID_SIGNED_ATTRIBUTES)
        }
        return CmsSigner(
            sid = sid,
            digest = ResponseAlgorithms.digest(fields[2]),
            attributes = fields[SIGNER_ATTRIBUTES_INDEX],
            signatureAlgorithm = ResponseAlgorithms.identifier(fields[SIGNER_ALGORITHM_INDEX]),
            signature =
                ResponseDer.octets(
                    fields[SIGNER_SIGNATURE_INDEX],
                    SIGNATURE_BYTES,
                    TimestampResponseRejection.INVALID_SIGNATURE,
                ),
        )
    }
}
