package kotlinxmlsigner.internal.opc

internal enum class OpcSignatureDiscoveryRejection {
    ORIGIN_PART,
    ORIGIN_RELATIONSHIP,
    SIGNATURE_RELATIONSHIP,
}

internal class OpcSignatureDiscoveryException(val reason: OpcSignatureDiscoveryRejection) :
    IllegalArgumentException("OPC signature discovery rejected: " + reason.name)

/** Resolves signature parts by OPC media types and relationships. */
internal object OpcSignatureDiscovery {
    private const val ORIGIN_MEDIA =
        "application/vnd.openxmlformats-package.digital-signature-origin"
    internal const val SIGNATURE_MEDIA =
        "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"
    private const val RELATIONSHIP_BASE =
        "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/"
    private const val ORIGIN_RELATIONSHIP = RELATIONSHIP_BASE + "origin"
    private const val SIGNATURE_RELATIONSHIP = RELATIONSHIP_BASE + "signature"

    fun discover(snapshot: OpcPackageSnapshot, checkpoint: () -> Unit = {}): List<OpcPart> {
        val metadata = OpcMetadata.inspect(snapshot, checkpoint)
        val (origin, signatures) = findSignatureParts(snapshot, metadata, checkpoint)
        var isOriginLinked = false
        val linkedSignatures = linkedSetOf<OpcPart>()
        for (relationship in metadata.relationships()) {
            checkpoint()
            when (relationship.type) {
                ORIGIN_RELATIONSHIP -> {
                    if (
                        relationship.sourceName != null ||
                            origin == null ||
                            relationship.target !== origin
                    ) {
                        reject(OpcSignatureDiscoveryRejection.ORIGIN_RELATIONSHIP)
                    }
                    isOriginLinked = true
                }
                SIGNATURE_RELATIONSHIP -> {
                    linkedSignatures.add(signatureTarget(relationship, origin, signatures))
                }
            }
        }
        if (origin != null && !isOriginLinked) {
            reject(OpcSignatureDiscoveryRejection.ORIGIN_RELATIONSHIP)
        }
        if (linkedSignatures != signatures) {
            reject(OpcSignatureDiscoveryRejection.SIGNATURE_RELATIONSHIP)
        }
        return linkedSignatures.toList()
    }

    private data class SignatureParts(val origin: OpcPart?, val signatures: Set<OpcPart>)

    private fun findSignatureParts(
        snapshot: OpcPackageSnapshot,
        metadata: OpcPackageMetadata,
        checkpoint: () -> Unit,
    ): SignatureParts {
        var origin: OpcPart? = null
        val signatures = linkedSetOf<OpcPart>()
        for (part in snapshot.parts()) {
            checkpoint()
            when (metadata.mediaType(part)?.let(::asciiPartKey)) {
                ORIGIN_MEDIA -> {
                    if (origin != null || part.size != 0) {
                        reject(OpcSignatureDiscoveryRejection.ORIGIN_PART)
                    }
                    origin = part
                }
                SIGNATURE_MEDIA -> {
                    signatures.add(part)
                }
            }
        }
        return SignatureParts(origin, signatures)
    }

    private fun signatureTarget(
        relationship: OpcRelationship,
        origin: OpcPart?,
        signatures: Set<OpcPart>,
    ): OpcPart {
        val target =
            relationship.target ?: reject(OpcSignatureDiscoveryRejection.SIGNATURE_RELATIONSHIP)
        if (origin == null || relationship.sourceName != origin.name || target !in signatures) {
            reject(OpcSignatureDiscoveryRejection.SIGNATURE_RELATIONSHIP)
        }
        return target
    }

    private fun reject(reason: OpcSignatureDiscoveryRejection): Nothing =
        throw OpcSignatureDiscoveryException(reason)
}
