package kotlinxmlsigner.internal.asic

import java.security.PublicKey
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureValueVerification
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class AsicVerificationLimits(
    val maxAuthenticatedBytes: Long = 67_108_864L,
    val maxSignatures: Int = 32,
) {
    init {
        require(maxAuthenticatedBytes >= 0 && maxSignatures >= 0)
    }
}

/** Archive integrity against the caller's key. Trust and XAdES level assessment are independent. */
internal class AsicPackageVerifier(
    private val xmlLimits: XmlLimits = XmlLimits(),
    private val limits: AsicVerificationLimits = AsicVerificationLimits(),
) {
    private val referenceLimits = XmlReferenceLimits()
    private val signatureLimits = SignatureOperationLimits()

    fun verify(
        container: AsicPackageSnapshot,
        key: PublicKey,
        baselineArchiveName: String? = null,
        checkpoint: () -> Unit = {},
    ): AsicPackageVerification =
        verify(
            container = container,
            keyForSignature = { _, _ -> key },
            baselineArchiveName = baselineArchiveName,
            checkpoint = checkpoint,
        )

    fun verify(
        container: AsicPackageSnapshot,
        keyForSignature: (String, Int) -> PublicKey?,
        baselineArchiveName: String? = null,
        checkpoint: () -> Unit = {},
    ): AsicPackageVerification {
        checkpoint()
        val archive = AsicArchivePolicy(container, isBaseline = baselineArchiveName != null)
        if (baselineArchiveName != null) requireAsicBaselineLayout(baselineArchiveName, container)
        val budget = AsicVerificationBudget(limits.maxAuthenticatedBytes, limits.maxSignatures)
        val signatures = ArrayList<AsicSignatureCheck>()
        val rejectedDocuments = ArrayList<AsicDocumentRejection>()
        for (path in container.signatureDocumentNames()) {
            checkpoint()
            val prepared =
                prepareOrRecord(
                    archive = archive,
                    path = path,
                    checkpoint = checkpoint,
                    rejections = rejectedDocuments,
                ) ?: continue
            budget.acceptSignatures(prepared.signatureKeys.size)
            val operation =
                AsicSignatureOperation(
                    archive = archive,
                    tree = prepared.tree,
                    canonicalLimit = xmlLimits.maxOutputBytes,
                    signatureLimits = signatureLimits,
                    budget = budget,
                )
            for ((index, signature) in prepared.signatureKeys.withIndex()) {
                checkpoint()
                val key = keyForSignature(path, index)
                signatures.add(
                    if (key == null) {
                        missingKey(path, index)
                    } else {
                        operation.verify(
                            path = path,
                            index = index,
                            signature = signature,
                            key = key,
                        )
                    },
                )
            }
        }
        return coverage(container, signatures, rejectedDocuments)
    }

    private fun prepareOrRecord(
        archive: AsicArchivePolicy,
        path: String,
        checkpoint: () -> Unit,
        rejections: MutableList<AsicDocumentRejection>,
    ): PreparedDocument? {
        val fault =
            try {
                return prepare(archive, path, checkpoint)
            } catch (failure: AsicPackageException) {
                AsicVerificationFault.Archive(failure.reason)
            } catch (failure: XmlProcessingException) {
                AsicVerificationFault.Xml(failure.reason)
            } catch (failure: XmlReferenceException) {
                AsicVerificationFault.Reference(failure.reason)
            }
        rejections.add(AsicDocumentRejection(path, fault))
        return null
    }

    private fun prepare(
        archive: AsicArchivePolicy,
        path: String,
        checkpoint: () -> Unit,
    ): PreparedDocument {
        val admitted =
            readAsicSignatureDocument(
                container = archive.container,
                path = path,
                baseline = archive.isBaseline,
                limits = xmlLimits,
                checkpoint = checkpoint,
            )
        val work = XmlSelectionWork(referenceLimits, checkpoint)
        val policy =
            XmlIdPolicy(
                registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                limits = referenceLimits,
                checkpoint = checkpoint,
            )
        // Reindex the unchanged document to register unqualified Id. Wrapper and children stay in
        // place.
        val snapshot =
            XmlSnapshot.fromDocument(
                document = admitted.snapshot.document,
                idPolicy = policy,
                limits = xmlLimits,
                work = work,
            )
        val keys = admitted.signatureKeys.map { snapshot.recordAtOrdinal(it.ordinal).key }
        return PreparedDocument(SignatureTree(snapshot, work), keys)
    }

    private data class PreparedDocument(
        val tree: SignatureTree,
        val signatureKeys: List<XmlNodeKey>,
    )
}

private fun missingKey(path: String, index: Int): AsicSignatureCheck =
    AsicSignatureCheck(
        documentPath = path,
        signatureIndex = index,
        state = AsicSignatureState.REJECTED,
        fault = AsicVerificationFault.Profile(AsicVerificationRejection.NO_CONFIGURED_KEY),
    )

private fun coverage(
    container: AsicPackageSnapshot,
    signatures: List<AsicSignatureCheck>,
    rejectedDocuments: List<AsicDocumentRejection>,
): AsicPackageVerification {
    val witnessed = signatures.flatMap { it.authenticatedPayloads }.mapTo(HashSet()) { it.path }
    val (covered, uncovered) = container.payloadNames().partition { it in witnessed }
    return AsicPackageVerification(
        container = container,
        signatures = snapshotList(signatures),
        documentsRejected = snapshotList(rejectedDocuments),
        coveredPayloads = snapshotList(covered),
        uncoveredPayloads = snapshotList(uncovered),
    )
}

private class AsicSignatureOperation(
    private val archive: AsicArchivePolicy,
    private val tree: SignatureTree,
    private val canonicalLimit: Int,
    private val signatureLimits: SignatureOperationLimits,
    private val budget: AsicVerificationBudget,
) {
    private val crypto = JcaSignatureCrypto(SignatureRsaPolicy(), tree.work.checkpoint)

    fun verify(
        path: String,
        index: Int,
        signature: XmlNodeKey,
        key: PublicKey,
    ): AsicSignatureCheck =
        try {
            checkIntegrity(path = path, index = index, signature = signature, key = key)
        } catch (_: AsicDigestMismatch) {
            AsicSignatureCheck(path, index, AsicSignatureState.INVALID_DIGEST)
        } catch (failure: AsicVerificationException) {
            rejected(path, index, failure.fault)
        } catch (failure: SignatureOperationException) {
            rejected(
                path,
                index,
                AsicVerificationFault.Primitive(SignatureFailure.Shape(failure.reason)),
            )
        } catch (failure: AsicPackageException) {
            rejected(path, index, AsicVerificationFault.Archive(failure.reason))
        } catch (failure: XmlProcessingException) {
            rejected(path, index, AsicVerificationFault.Xml(failure.reason))
        } catch (failure: XmlReferenceException) {
            rejected(path, index, AsicVerificationFault.Reference(failure.reason))
        } catch (failure: CanonicalProjectionException) {
            rejected(
                path,
                index,
                AsicVerificationFault.Primitive(SignatureFailure.Projection(failure.reason)),
            )
        }

    private fun checkIntegrity(
        path: String,
        index: Int,
        signature: XmlNodeKey,
        key: PublicKey,
    ): AsicSignatureCheck {
        val header = AsicSignatureHeaderParser(tree, signatureLimits).parse(signature)
        val canonical = SignatureCanonicalWork(signatureLimits, canonicalLimit, tree.work)
        val isValid = SignatureValueVerification(tree, crypto).verify(header.shape, key, canonical)
        if (!isValid) {
            return AsicSignatureCheck(path, index, AsicSignatureState.INVALID_SIGNATURE)
        }
        val authenticated =
            AsicAuthenticatedReferences(
                    archive = archive,
                    tree = tree,
                    crypto = crypto,
                    canonicalWork = canonical,
                    limits = signatureLimits,
                    budget = budget,
                )
                .verify(header)
        return AsicSignatureCheck(
            documentPath = path,
            signatureIndex = index,
            state = AsicSignatureState.VALID,
            authenticatedPayloads = snapshotList(authenticated),
        )
    }

    private fun rejected(
        path: String,
        index: Int,
        fault: AsicVerificationFault,
    ): AsicSignatureCheck =
        AsicSignatureCheck(
            documentPath = path,
            signatureIndex = index,
            state = AsicSignatureState.REJECTED,
            fault = fault,
        )
}
