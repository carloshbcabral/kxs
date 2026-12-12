package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** One owned XML source, explicit bounded local targets and one final all-reference signature. */
internal class SameDocumentCreationEngine(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val inputs: SignatureVerificationInputs,
) {
    private val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(xml: String, keyPair: KeyPair, options: XmlSameDocumentSignatureOptions): String {
        requireLimits(options.targets.size)
        val source = unsigned(xml)
        val targets = SameDocumentTargetSelection(source, work, inputs).resolve(options.targets)
        return sign(
            source = source,
            keyPair = keyPair,
            algorithm = options.signatureAlgorithm,
            plan = SameDocumentCreationPlan(targets, prependTo = null),
        )
    }

    fun createSelected(
        xml: String,
        keyPair: KeyPair,
        algorithm: XmlSignatureAlgorithm,
        select: (XmlSnapshot) -> SameDocumentCreationPlan,
    ): String {
        val source = unsigned(xml)
        val plan = select(source)
        requireLimits(plan.targets.size)
        return sign(source = source, keyPair = keyPair, algorithm = algorithm, plan = plan)
    }

    private fun unsigned(xml: String): XmlSnapshot =
        XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
            .also(documents::requireUnsigned)

    private fun sign(
        source: XmlSnapshot,
        keyPair: KeyPair,
        algorithm: XmlSignatureAlgorithm,
        plan: SameDocumentCreationPlan,
    ): String {
        val signatureMethod = SignatureMethod.fromUri(algorithm.uri)
        val signer = signer(signatureMethod)
        val placeholder = ByteArray(signer.signatureWidth(keyPair.public))
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = operationLimits.maxCanonicalBytes,
                delegate = JcaSignatureCrypto(rsaPolicy, work.checkpoint),
                checkpoint = work.checkpoint,
            )
        var referenceBytes = 0L
        val digests =
            plan.targets.map { target ->
                val selection = XmlReferenceSelection.resolve(source, target.parsed, work)
                val bytes = canonical.write(selection, method, isSignedInfo = false)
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
        return documents.complete(
            input =
                CreationSigningInput(
                    unsigned = unsigned,
                    canonical = canonical,
                    method = method,
                    referenceBytes = referenceBytes,
                    crypto = crypto,
                    referenceCount = plan.targets.size,
                ),
            publicKey = keyPair.public,
            sign = { signedInfo ->
                DetachedPrivateKeyPolicy.require(keyPair.private, signatureMethod, work.checkpoint)
                signer.sign(keyPair.private, keyPair.public, signedInfo)
            },
            finalDocument = finalDocument,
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

    private fun signer(method: SignatureMethod): CreationJca =
        CreationJca(
            policy = rsaPolicy,
            method = method,
            maximumSignatureBytes = operationLimits.maxSignatureBytes,
            maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )

    private companion object {
        const val SHA256_DIGEST_LEXICAL_CHARACTERS: Int = 44
    }
}

/** Snapshot-bound targets and an optional profile-owned parent outside all of those targets. */
internal data class SameDocumentCreationPlan(
    val targets: List<SameDocumentReferenceInput>,
    val prependTo: XmlNodeKey?,
)
