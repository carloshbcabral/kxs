package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Shared final-context signing and serialized self-verification for bounded creation forms. */
internal class CreationDocumentSupport(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
) {
    fun <K : Any> complete(
        input: CreationSigningInput<K>,
        publicKey: K,
        sign: (ByteArray) -> ByteArray,
        finalDocument: (ByteArray) -> XmlDocument,
        validateFinal: ((XmlSnapshot, SignatureEngineResult) -> Unit)? = null,
    ): String {
        val signedInfo = prepareSigning(input)
        val signature = sign(signedInfo)
        val serialized = serialize(finalDocument(signature))
        verifyFinal(
            serialized = serialized,
            publicKey = publicKey,
            crypto = input.crypto,
            expectedReferenceCount = input.referenceCount,
            validateFinal = validateFinal,
        )
        work.checkpoint()
        return serialized
    }

    fun canonicalSignedInfo(
        source: XmlSnapshot,
        canonical: SignatureCanonicalWork,
        method: SignatureCanonicalization,
    ): ByteArray {
        val signature = onlySignature(source)
        val signedInfo = SignatureTree(source, work).elements(signature).first()
        val selection =
            XmlNodeSelection.Builder(source, work).includeSubtree(signedInfo).build(signedInfo)
        return canonical.write(selection, method, isSignedInfo = true)
    }

    fun <K : Any> verifyFinal(
        serialized: String,
        publicKey: K,
        crypto: CreationCanonicalBudget<K>,
        expectedReferenceCount: Int = 1,
        validateFinal: ((XmlSnapshot, SignatureEngineResult) -> Unit)? = null,
    ) {
        verifySerialized(
            serialized = serialized,
            publicKey = publicKey,
            crypto = crypto,
            manifestLimits = null,
        ) { final, result ->
            if (result.references.size != expectedReferenceCount) {
                rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
            }
            validateFinal?.invoke(final, result)
        }
    }

    fun <K : Any> verifyManifestFinal(
        serialized: String,
        publicKey: K,
        crypto: CreationCanonicalBudget<K>,
        manifestLimits: XmlSignatureManifestLimits,
        expected: ManifestReferenceOrder,
    ) {
        verifySerialized(
            serialized = serialized,
            publicKey = publicKey,
            crypto = crypto,
            manifestLimits = manifestLimits,
        ) { _, result ->
            val manifest = checkNotNull(result.manifest)
            if (
                manifest.state != SignatureCheckState.VALID ||
                    result.references.map { it.reference.uri } != expected.directUris ||
                    manifest.references.map { it.uri } != expected.childUris
            ) {
                rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
            }
        }
    }

    private fun <K : Any> verifySerialized(
        serialized: String,
        publicKey: K,
        crypto: CreationCanonicalBudget<K>,
        manifestLimits: XmlSignatureManifestLimits?,
        validate: (XmlSnapshot, SignatureEngineResult) -> Unit,
    ) {
        val final =
            XmlSnapshot.prepare(
                xml = serialized,
                idPolicy = idPolicy,
                limits = generatedXmlLimits(),
                work = work,
            )
        val result =
            SignatureVerificationEngine(
                    tree = SignatureTree(final, work),
                    limits = operationLimits.copy(maxCanonicalBytes = crypto.remainingBytes),
                    xmlOutputLimit = xmlLimits.maxOutputBytes,
                    crypto = crypto,
                    manifestLimits = manifestLimits,
                )
                .verify(onlySignature(final), publicKey)
        if (result.integrityState != SignatureCheckState.VALID) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        validate(final, result)
    }

    fun snapshot(document: XmlDocument): XmlSnapshot =
        try {
            XmlSnapshot.fromDocument(
                document = document,
                idPolicy = idPolicy,
                limits = generatedXmlLimits(),
                work = work,
            )
        } catch (failure: XmlProcessingException) {
            // Generated snapshots borrow the output quota as their normalization input bound.
            // Caller-input parsing is separate and retains its original INPUT_LIMIT category.
            if (failure.reason == XmlRejection.INPUT_LIMIT) {
                throw XmlProcessingException(XmlRejection.OUTPUT_LIMIT)
            }
            throw failure
        }

    fun serialize(document: XmlDocument): String =
        CanonicalDocumentWriter.write(
                document = document,
                includeComments = true,
                maxOutputBytes = xmlLimits.maxOutputBytes,
                checkpoint = work.checkpoint,
            )
            .decodeToString(throwOnInvalidSequence = true)

    fun generatedXmlLimits(): XmlLimits =
        XmlLimits(
            maxInputBytes = xmlLimits.maxOutputBytes,
            maxOutputBytes = xmlLimits.maxOutputBytes,
            maxDepth = xmlLimits.maxDepth,
            maxNodes = xmlLimits.maxNodes,
            maxAttributesPerElement = xmlLimits.maxAttributesPerElement,
            maxNamespacesPerElement = xmlLimits.maxNamespacesPerElement,
            maxTextCharacters = xmlLimits.maxTextCharacters,
        )

    fun requireUnsigned(source: XmlSnapshot) {
        for (ordinal in 1 until source.nodeCount) {
            work.selectionVisit()
            val node = source.recordAtOrdinal(ordinal).node
            if (node is XmlElement && isSignature(node)) {
                rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            }
        }
    }

    private fun onlySignature(source: XmlSnapshot): XmlNodeKey {
        var selected: XmlNodeKey? = null
        for (ordinal in 1 until source.nodeCount) {
            work.selectionVisit()
            val record = source.recordAtOrdinal(ordinal)
            val node = record.node
            if (node is XmlElement && isSignature(node)) {
                if (selected != null) rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
                selected = record.key
            }
        }
        return selected ?: rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
    }
}

private fun isSignature(element: XmlElement): Boolean =
    element.name.namespaceUri == SignatureAlgorithms.NAMESPACE &&
        element.name.localName == "Signature"

internal fun CreationDocumentSupport.prepareSigning(input: CreationSigningInput<*>): ByteArray {
    // Reserve the full serialized width and final verification budget before signing.
    serialize(input.unsigned.document)
    val signedInfo = canonicalSignedInfo(input.unsigned, input.canonical, input.method)
    input.crypto.charge(signedInfo)
    val replayAllowance = input.crypto.remainingBytes.toLong() - signedInfo.size
    if (input.referenceBytes > replayAllowance) {
        rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
    }
    return signedInfo
}

/** Replay order includes every shared child once per path through the Manifest graph. */
internal data class ManifestReferenceOrder(
    val directUris: List<String>,
    val childUris: List<String>,
)
