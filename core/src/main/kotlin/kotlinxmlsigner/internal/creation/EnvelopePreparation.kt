package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlIdIndex
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.XmlName

/** Prepares a single envelope reference using the same work and budget as final readback. */
internal class EnvelopePreparation<K : Any>(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
    private val operations: CreationOperations<K>,
) {
    val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun admitEnveloped(xml: String): XmlSnapshot {
        requireCapacity(REQUIRED_TRANSFORMS)
        return unsigned(xml)
    }

    fun enveloped(
        source: XmlSnapshot,
        placeholderWidth: Int,
        methods: EnvelopedCanonicalization,
        target: EnvelopedCreationTarget,
        leafCertificate: ByteArray? = null,
    ): PreparedEnvelope<K> {
        val builder =
            CreationSignatureTree(
                signedInfoMethod = methods.signedInfo,
                referenceMethod = methods.reference,
                referenceUri = target.uri,
                signatureMethod = signatureMethod,
                checkpoint = work.checkpoint,
                leafCertificate = leafCertificate,
            )
        return prepareReference(
            snapshot = source,
            uri = target.uri,
            methods = methods,
            placeholder = ByteArray(placeholderWidth),
        ) { digest, value ->
            builder.place(
                source = source,
                digest = digest,
                signature = value,
                insertion = target.insertion,
            )
        }
    }

    fun enveloping(
        xml: String,
        objectId: String,
        signatureWidth: () -> Int,
    ): PreparedEnvelope<K> {
        requireCapacity(1)
        XmlIdIndex.normalize(
            value = objectId,
            policy = XmlIdValuePolicy.EXACT_NCNAME,
            limits = work.limits,
            checkpoint = work.checkpoint,
        )
        if (
            idPolicy.valuePolicy(XmlName(namespaceUri = "", localName = "Id", prefix = "")) == null
        ) {
            rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        }
        val source = unsigned(xml)
        val placeholder = ByteArray(signatureWidth())
        val builder = EnvelopingSignatureTree(objectId, signatureMethod, work.checkpoint)
        val template =
            documents.snapshot(
                builder.build(
                    source = source,
                    digest = ByteArray(SignatureAlgorithms.SHA256_BYTES),
                    signature = placeholder,
                ),
            )
        // Index the generated Object under the same explicit caller policy. A collision anywhere
        // in the payload is rejected by snapshot construction before a private operation.
        val target =
            template.findId(objectId) ?: rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        if (template.record(target).parent != template.rootKey) {
            rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        }
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        return prepareReference(
            snapshot = template,
            uri = "#$objectId",
            methods = EnvelopedCanonicalization(signedInfo = method, reference = method),
            placeholder = placeholder,
        ) { digest, value ->
            builder.build(source, digest, value)
        }
    }

    private fun prepareReference(
        snapshot: XmlSnapshot,
        uri: String,
        methods: EnvelopedCanonicalization,
        placeholder: ByteArray,
        render: (ByteArray, ByteArray) -> XmlDocument,
    ): PreparedEnvelope<K> {
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val reference =
            XmlReferenceSelection.resolve(
                snapshot = snapshot,
                present = true,
                value = uri,
                work = work,
            )
        val bytes = canonical.write(reference, methods.reference, isSignedInfo = false)
        val crypto =
            CreationCanonicalBudget(operationLimits.maxCanonicalBytes, operations, work.checkpoint)
        val digest = crypto.digest(bytes)
        val place: (ByteArray) -> XmlDocument = { value -> render(digest, value) }
        return PreparedEnvelope(
            input =
                CreationSigningInput(
                    unsigned = documents.snapshot(place(placeholder)),
                    canonical = canonical,
                    method = methods.signedInfo,
                    referenceBytes = bytes.size.toLong(),
                    crypto = crypto,
                ),
            place = place,
        )
    }

    private fun requireCapacity(transforms: Int) {
        work.checkpoint()
        if (operationLimits.maxReferences < 1) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (operationLimits.maxTransformsPerReference < transforms) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
    }

    private fun unsigned(xml: String): XmlSnapshot {
        val source =
            XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
        documents.requireUnsigned(source)
        if (operationLimits.maxDigestLexicalCharacters < SHA256_DIGEST_LEXICAL_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return source
    }

    private companion object {
        const val REQUIRED_TRANSFORMS: Int = 2
        const val SHA256_DIGEST_LEXICAL_CHARACTERS: Int = 44
    }
}

internal data class EnvelopedCreationTarget(
    val uri: String,
    val insertion: Int? = null,
    val validateFinal: ((XmlSnapshot, SignatureEngineResult) -> Unit)? = null,
)

internal data class PreparedEnvelope<K : Any>(
    val input: CreationSigningInput<K>,
    val place: (ByteArray) -> XmlDocument,
)

internal data class EnvelopedCanonicalization(
    val signedInfo: SignatureCanonicalization,
    val reference: SignatureCanonicalization,
)
