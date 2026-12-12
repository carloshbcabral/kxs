package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.internal.creation.CreationCanonicalBudget
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

internal const val XADES_REFERENCE_COUNT: Int = 2
private const val SHA256_DIGEST_BYTES = 32
private const val FINAL_CANONICAL_PASSES = 2L

internal val XADES_CANONICALIZATION =
    checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))

/** Prepares both references and issues a receipt only after serialized verification. */
internal class XadesCreationPreparation(
    private val tree: XadesSignatureTree,
    private val documents: CreationDocumentSupport,
    private val limits: SignatureVerificationOptions,
    private val work: XmlSelectionWork,
) {
    fun <K : Any> complete(
        source: XmlSnapshot,
        publicKey: K,
        signatureWidth: Int,
        operations: CreationOperations<K>,
        sign: (ByteArray) -> ByteArray,
    ): XmlXadesSignatureCreation.Created {
        val placeholder = ByteArray(signatureWidth)
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = limits.signature.maxCanonicalBytes,
                delegate = operations,
                checkpoint = work.checkpoint,
            )
        val signed =
            prepareSignedInfo(
                source = source,
                placeholder = placeholder,
                crypto = crypto,
            )
        val value = sign(signed.signedInfo)
        val serialized =
            documents.serialize(
                tree.append(
                    source = source,
                    dataDigest = signed.dataHash,
                    objectDigest = signed.propertiesHash,
                    value = value,
                ),
            )
        var receipt: XmlXadesSignatureCreation.Created? = null
        documents.verifyFinal(
            serialized = serialized,
            publicKey = publicKey,
            crypto = crypto,
            expectedReferenceCount = XADES_REFERENCE_COUNT,
            validateFinal = { snapshot, result ->
                receipt =
                    XadesCreationReadback(documents, limits, work)
                        .read(
                            serialized = serialized,
                            result = result,
                            snapshot = snapshot,
                            signatureTree = tree,
                            crypto = crypto,
                        )
            },
        )
        work.checkpoint()
        return checkNotNull(receipt)
    }

    private fun prepareSignedInfo(
        source: XmlSnapshot,
        placeholder: ByteArray,
        crypto: CreationCanonicalBudget<*>,
    ): XadesCanonicalInput {
        val emptyDigest = ByteArray(SHA256_DIGEST_BYTES)
        val pending =
            documents.snapshot(
                tree.append(
                    source = source,
                    dataDigest = emptyDigest,
                    objectDigest = emptyDigest,
                    value = placeholder,
                ),
            )
        val canonical = SignatureCanonicalWork(limits.signature, limits.xml.maxOutputBytes, work)
        val payload = canonicalReference(pending, tree.references.payload.referenceUri, canonical)
        val properties =
            canonicalReference(pending, "#${tree.references.signedProperties}", canonical)
        val dataDigest = crypto.digest(payload)
        val propertiesDigest = crypto.digest(properties)
        val unsigned =
            documents.snapshot(
                tree.append(
                    source = source,
                    dataDigest = dataDigest,
                    objectDigest = propertiesDigest,
                    value = placeholder,
                ),
            )
        documents.serialize(unsigned.document)
        val signedInfo = documents.canonicalSignedInfo(unsigned, canonical, XADES_CANONICALIZATION)
        crypto.charge(signedInfo)
        reserveFinalReplay(
            unsigned = unsigned,
            referenceBytes = payload.size.toLong() + properties.size,
            signedInfoBytes = signedInfo.size,
            crypto = crypto,
        )
        return XadesCanonicalInput(
            signedInfo = signedInfo,
            dataHash = dataDigest,
            propertiesHash = propertiesDigest,
        )
    }

    private fun reserveFinalReplay(
        unsigned: XmlSnapshot,
        referenceBytes: Long,
        signedInfoBytes: Int,
        crypto: CreationCanonicalBudget<*>,
    ) {
        // Both the final verifier and the byte receipt replay these exact canonical selections.
        val needed = (referenceBytes + signedInfoBytes) * FINAL_CANONICAL_PASSES
        if (needed > crypto.remainingBytes.toLong()) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        if (unsigned.idClaimCount > work.limits.maxIdClaims - work.processedIdClaims) {
            rejectReference(XmlReferenceRejection.ID_LIMIT)
        }
    }

    private fun canonicalReference(
        source: XmlSnapshot,
        uri: String,
        canonical: SignatureCanonicalWork,
    ): ByteArray =
        canonical.write(
            XmlReferenceSelection.resolve(
                snapshot = source,
                present = true,
                value = uri,
                work = work,
            ),
            XADES_CANONICALIZATION,
            isSignedInfo = false,
        )
}

private data class XadesCanonicalInput(
    val signedInfo: ByteArray,
    val dataHash: ByteArray,
    val propertiesHash: ByteArray,
)
