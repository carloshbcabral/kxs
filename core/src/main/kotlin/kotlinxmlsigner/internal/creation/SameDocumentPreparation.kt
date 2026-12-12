package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Admits complete targets on one owned snapshot before measuring the signing key. */
internal class SameDocumentPreparation(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
) {
    val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun direct(
        xml: String,
        targets: List<XmlSameDocumentReferenceTarget>,
        inputs: SignatureVerificationInputs,
    ): SameDocumentSelection {
        requireLimits(targets.size)
        val source = unsigned(xml)
        val selected = SameDocumentTargetSelection(source, work, inputs).resolve(targets)
        return SameDocumentSelection(source, SameDocumentCreationPlan(selected, prependTo = null))
    }

    fun selected(
        xml: String,
        select: (XmlSnapshot) -> SameDocumentCreationPlan,
    ): SameDocumentSelection {
        val source = unsigned(xml)
        val plan = select(source)
        requireLimits(plan.targets.size)
        return SameDocumentSelection(source, plan)
    }

    private fun unsigned(xml: String): XmlSnapshot =
        XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
            .also(documents::requireUnsigned)

    fun <K : Any> prepare(
        selection: SameDocumentSelection,
        signatureMethod: SignatureMethod,
        signatureWidth: Int,
        operations: CreationOperations<K>,
    ): PreparedSignature<K> {
        val (source, plan) = selection
        val placeholder = ByteArray(signatureWidth)
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = operationLimits.maxCanonicalBytes,
                delegate = operations,
                checkpoint = work.checkpoint,
            )
        var referenceBytes = 0L
        val digests =
            plan.targets.map { target ->
                val nodes = XmlReferenceSelection.resolve(source, target.parsed, work)
                val bytes = canonical.write(nodes, method, isSignedInfo = false)
                referenceBytes += bytes.size.toLong()
                if (referenceBytes > operationLimits.maxCanonicalBytes.toLong()) {
                    rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
                }
                SameDocumentReferenceDigest(target.uri, crypto.digest(bytes))
            }
        val builder = SameDocumentSignatureTree(method, signatureMethod, work.checkpoint)
        val parent = plan.prependTo
        val finalDocument = { value: ByteArray ->
            if (parent == null) {
                builder.append(source, digests, value)
            } else {
                builder.prepend(
                    source = source,
                    references = digests,
                    signature = value,
                    parent = parent,
                )
            }
        }
        val unsigned = documents.snapshot(finalDocument(placeholder))
        return PreparedSignature(
            input =
                CreationSigningInput(
                    unsigned = unsigned,
                    canonical = canonical,
                    method = method,
                    referenceBytes = referenceBytes,
                    crypto = crypto,
                    referenceCount = plan.targets.size,
                ),
            place = finalDocument,
        )
    }

    private fun requireLimits(count: Int) {
        work.checkpoint()
        if (count == 0 || count > operationLimits.maxReferences) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (operationLimits.maxTransformsPerReference < 1) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        if (operationLimits.maxDigestLexicalCharacters < SHA256_DIGEST_LEXICAL_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
    }

    private companion object {
        const val SHA256_DIGEST_LEXICAL_CHARACTERS: Int = 44
    }
}

/** Snapshot-bound targets and an optional profile-owned parent outside all of those targets. */
internal data class SameDocumentCreationPlan(
    val targets: List<SameDocumentReferenceInput>,
    val prependTo: XmlNodeKey?,
)

internal data class SameDocumentSelection(
    val source: XmlSnapshot,
    val plan: SameDocumentCreationPlan,
)
