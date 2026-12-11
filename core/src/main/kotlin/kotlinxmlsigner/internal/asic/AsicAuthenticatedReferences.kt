package kotlinxmlsigner.internal.asic

import java.security.MessageDigest
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.signature.SignatureReferenceValidator
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class AsicArchivePolicy(val container: AsicPackageSnapshot, val isBaseline: Boolean)

internal class AsicVerificationBudget(
    private var remainingBytes: Long,
    private var remainingSignatures: Int,
) {
    init {
        require(remainingBytes >= 0 && remainingSignatures >= 0)
    }

    fun acceptSignatures(count: Int) {
        if (count > remainingSignatures) {
            rejectAsicVerification(AsicVerificationRejection.SIGNATURE_COUNT_LIMIT)
        }
        remainingSignatures -= count
    }

    fun chargePart(bytes: Int) {
        if (bytes > remainingBytes) {
            rejectAsicVerification(AsicVerificationRejection.PAYLOAD_WORK_LIMIT)
        }
        remainingBytes -= bytes
    }
}

/** Only constructed after SignedInfo is authenticated, over the source-bound signature header. */
internal class AsicAuthenticatedReferences(
    private val archive: AsicArchivePolicy,
    private val tree: SignatureTree,
    private val crypto: SignatureCrypto,
    canonicalWork: SignatureCanonicalWork,
    limits: SignatureOperationLimits,
    private val budget: AsicVerificationBudget,
) {
    private val container = archive.container
    private val referenceParser = AsicReferenceParser(tree, limits)
    private val maxManifestMembers = limits.maxReferences
    private val validator =
        SignatureReferenceValidator(
            tree = tree,
            canonicalWork = canonicalWork,
            crypto = crypto,
            isManifestAllowed = true,
        )
    private val payloadPaths = container.payloadNames().toSet()

    fun verify(header: AsicSignatureHeader): List<AsicMemberWitness> {
        val witnesses = ArrayList<AsicMemberWitness>()
        var propertyCount = 0
        var hasSimpleMember = false
        for ((index, key) in header.referenceKeys.withIndex()) {
            tree.work.selectionVisit()
            when (val reference = referenceParser.parse(key)) {
                is AsicReference.Properties -> {
                    if (propertyCount++ != 0) {
                        rejectAsicVerification(AsicVerificationRejection.SIGNED_PROPERTIES)
                    }
                    verifyProperties(header, reference.local)
                }
                is AsicReference.Manifest -> {
                    witnesses += verifyManifest(header, reference.local, index)
                }
                is AsicReference.Member -> {
                    if (container.kind == AsicKind.SIMPLE && hasSimpleMember) {
                        rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
                    }
                    hasSimpleMember = true
                    verifyMember(reference, listOf(index))?.let(witnesses::add)
                }
            }
        }
        if (propertyCount != 1) rejectAsicVerification(AsicVerificationRejection.SIGNED_PROPERTIES)
        if (witnesses.isEmpty()) rejectAsicVerification(AsicVerificationRejection.PAYLOAD_REQUIRED)
        return witnesses
    }

    private fun verifyProperties(header: AsicSignatureHeader, reference: SignatureReference) {
        val target = verifyLocal(reference, AsicVerificationRejection.SIGNED_PROPERTIES)
        tree.element(key = target, localName = "SignedProperties", namespace = XADES_NAMESPACE)
        val properties =
            tree.snapshot.record(target).parent
                ?: rejectAsicVerification(AsicVerificationRejection.SIGNED_PROPERTIES)
        tree.element(
            key = properties,
            localName = "QualifyingProperties",
            namespace = XADES_NAMESPACE,
        )
        requireOwnedObject(header, properties, AsicVerificationRejection.SIGNED_PROPERTIES)
        val attributes = tree.attributes(properties, setOf("Target", "Id"))
        if (attributes["Target"] != "#${header.id}") {
            rejectAsicVerification(AsicVerificationRejection.SIGNED_PROPERTIES)
        }
    }

    private fun verifyManifest(
        header: AsicSignatureHeader,
        reference: SignatureReference,
        directIndex: Int,
    ): List<AsicMemberWitness> {
        if (archive.isBaseline || container.kind != AsicKind.EXTENDED) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        val manifest = verifyLocal(reference, AsicVerificationRejection.MANIFEST_TARGET)
        tree.element(manifest, "Manifest")
        tree.attributes(manifest, setOf("Id"))
        requireOwnedObject(header, manifest, AsicVerificationRejection.MANIFEST_TARGET)
        val members = tree.elements(manifest)
        if (members.size !in 1..maxManifestMembers) {
            rejectAsicVerification(AsicVerificationRejection.MANIFEST_REFERENCE_LIMIT)
        }
        return members.mapIndexedNotNull { childIndex, key ->
            val child = referenceParser.parse(key)
            if (child !is AsicReference.Member || child.uri == null) {
                rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
            }
            verifyMember(child, listOf(directIndex, childIndex))
        }
    }

    private fun verifyMember(
        reference: AsicReference.Member,
        indexes: List<Int>,
    ): AsicMemberWitness? {
        val name = reference.uri?.let(container::resolvePartName) ?: impliedMemberName()
        if (container.kind == AsicKind.SIMPLE && name !in payloadPaths) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        val size = checkNotNull(container.partSize(name))
        budget.chargePart(size)
        tree.work.checkpoint()
        val bytes = checkNotNull(container.copyPart(name))
        val isMatching = MessageDigest.isEqual(crypto.digest(bytes), reference.digest)
        tree.work.checkpoint()
        if (!isMatching) throw AsicDigestMismatch()
        return if (name in payloadPaths) AsicMemberWitness(name, snapshotList(indexes)) else null
    }

    private fun impliedMemberName(): String {
        if (archive.isBaseline || container.kind != AsicKind.SIMPLE) {
            rejectAsicVerification(AsicVerificationRejection.UNSUPPORTED_REFERENCE_FORM)
        }
        return payloadPaths.single()
    }

    private fun verifyLocal(
        reference: SignatureReference,
        fault: AsicVerificationRejection,
    ): XmlNodeKey {
        val result = validator.check(reference)
        if (result.state == SignatureCheckState.INVALID) throw AsicDigestMismatch()
        if (result.state != SignatureCheckState.VALID) {
            val reason = result.failure?.let { AsicVerificationFault.Primitive(it) }
            throw AsicVerificationException(reason ?: AsicVerificationFault.Profile(fault))
        }
        return result.selection?.targetKey ?: rejectAsicVerification(fault)
    }

    private fun requireOwnedObject(
        header: AsicSignatureHeader,
        target: XmlNodeKey,
        fault: AsicVerificationRejection,
    ) {
        val parent = tree.snapshot.record(target).parent ?: rejectAsicVerification(fault)
        if (
            !tree.isElement(parent, "Object") ||
                tree.snapshot.record(parent).parent != header.shape.signature
        ) {
            rejectAsicVerification(fault)
        }
    }
}

internal class AsicDigestMismatch : IllegalArgumentException("ASiC reference digest differs")
