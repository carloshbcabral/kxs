package kotlinxmlsigner.internal.odf

import java.security.MessageDigest
import java.security.PublicKey
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlOctetInput

internal sealed interface OdfPackageSignatureResult {
    /**
     * Complete required package membership, with the actual authenticated representation per file.
     */
    class Authenticated(covered: List<OdfAuthenticatedMember>) : OdfPackageSignatureResult {
        val covered: List<OdfAuthenticatedMember> = snapshotList(covered)
    }

    enum class Rejected : OdfPackageSignatureResult {
        MISSING_SIGNATURE,
        MULTIPLE_SIGNATURES_UNSUPPORTED,
        SIGNATURE_STRUCTURE,
        UNSUPPORTED_REFERENCE,
        UNSUPPORTED_TRANSFORM,
        INCOMPLETE_INVENTORY,
        SIGNATURE_MISMATCH,
        MEMBER_DIGEST_MISMATCH,
        MEMBER_INPUT_LIMIT,
    }
}

internal data class OdfAuthenticatedMember(val name: String, val canonicalization: String?)

internal class OdfSignatureException(val reason: OdfPackageSignatureResult.Rejected) :
    IllegalArgumentException("OpenDocument signature rejected: ${reason.name}.")

internal fun rejectOdfSignature(reason: OdfPackageSignatureResult.Rejected): Nothing =
    throw OdfSignatureException(reason)

/** An operation over a stable admitted package and a key selected by receiver policy. */
internal class OdfPackageSignatureVerifier(
    private val limits: SignatureOperationLimits = SignatureOperationLimits(),
) {
    fun verify(
        packageSnapshot: OdfPackageSnapshot,
        key: PublicKey,
        checkpoint: () -> Unit = {},
    ): OdfPackageSignatureResult =
        try {
            checkpoint()
            val bytes =
                packageSnapshot.copyDocumentSignatures()
                    ?: rejectOdfSignature(Rejected.MISSING_SIGNATURE)
            Verification(packageSnapshot, limits, checkpoint).verify(bytes, key)
        } catch (failure: OdfSignatureException) {
            failure.reason
        } catch (failure: SignatureOperationException) {
            if (failure.reason in signatureBudgetReasons) {
                Rejected.MEMBER_INPUT_LIMIT
            } else {
                Rejected.SIGNATURE_STRUCTURE
            }
        } catch (failure: XmlProcessingException) {
            if (failure.reason in xmlBudgetReasons) {
                Rejected.MEMBER_INPUT_LIMIT
            } else {
                Rejected.SIGNATURE_STRUCTURE
            }
        } catch (_: XmlReferenceException) {
            Rejected.SIGNATURE_STRUCTURE
        }
}

private typealias Rejected = OdfPackageSignatureResult.Rejected

private val signatureBudgetReasons =
    setOf(
        SignatureRejection.SIGNED_INFO_LIMIT,
        SignatureRejection.REFERENCE_BYTES_LIMIT,
        SignatureRejection.CANONICAL_BYTES_LIMIT,
        SignatureRejection.VALUE_LIMIT,
    )

private val xmlBudgetReasons =
    setOf(
        XmlRejection.INPUT_LIMIT,
        XmlRejection.OUTPUT_LIMIT,
        XmlRejection.DEPTH_LIMIT,
        XmlRejection.NODE_LIMIT,
        XmlRejection.ATTRIBUTE_LIMIT,
        XmlRejection.NAMESPACE_LIMIT,
        XmlRejection.TEXT_LIMIT,
    )

private class Verification(
    private val packageSnapshot: OdfPackageSnapshot,
    private val limits: SignatureOperationLimits,
    private val checkpoint: () -> Unit,
) {
    private val xmlLimits = XmlLimits()
    private val referenceLimits = XmlReferenceLimits()
    private val work = XmlSelectionWork(referenceLimits, checkpoint)
    private val canonical = SignatureCanonicalWork(limits, xmlLimits.maxOutputBytes, work)
    private val crypto = JcaSignatureCrypto(SignatureRsaPolicy(), checkpoint)
    private var remainingDigestBytes = limits.maxCanonicalBytes

    fun verify(signatureBytes: ByteArray, key: PublicKey): OdfPackageSignatureResult.Authenticated {
        val signatureSnapshot = snapshot(parseXml(signatureBytes), isSignature = true)
        val tree = SignatureTree(signatureSnapshot, work)
        val shape = OdfSignatureShapeParser(tree, limits).parse()
        val expectedInventory = packageSnapshot.partNames().toSet() - ODF_DOCUMENT_SIGNATURES
        val names = shape.members.map { it.name }
        if (names.size != expectedInventory.size || names.toSet() != expectedInventory) {
            rejectOdfSignature(Rejected.INCOMPLETE_INVENTORY)
        }
        confirmSignedInfo(shape, signatureSnapshot, key)
        val coverage = shape.members.map(::confirmMember)
        checkpoint()
        return OdfPackageSignatureResult.Authenticated(coverage)
    }

    private fun confirmSignedInfo(
        shape: OdfSignatureShape,
        signature: XmlSnapshot,
        key: PublicKey,
    ) {
        val selection =
            XmlNodeSelection.Builder(signature, work)
                .includeSubtree(shape.signedInfo)
                .build(shape.signedInfo)
        val canonicalBytes = canonical.write(selection, shape.canonicalization, isSignedInfo = true)
        if (
            !crypto.verify(
                key = key,
                signedInfo = canonicalBytes,
                signatureValue = shape.signatureValue,
                method = shape.method,
            )
        ) {
            rejectOdfSignature(Rejected.SIGNATURE_MISMATCH)
        }
    }

    private fun confirmMember(member: OdfSignatureMember): OdfAuthenticatedMember {
        checkpoint()
        val raw =
            packageSnapshot.copyPart(member.name)
                ?: rejectOdfSignature(Rejected.INCOMPLETE_INVENTORY)
        val input =
            member.canonicalization?.let { method ->
                val xml = snapshot(parseXml(raw), isSignature = false)
                val document = xml.documentKey
                val selection =
                    XmlNodeSelection.Builder(xml, work).includeSubtree(document).build(document)
                canonical.write(selection, method, isSignedInfo = false)
            } ?: raw
        if (input.size > limits.maxReferenceBytes || input.size > remainingDigestBytes) {
            rejectOdfSignature(Rejected.MEMBER_INPUT_LIMIT)
        }
        remainingDigestBytes -= input.size
        if (!MessageDigest.isEqual(crypto.digest(input), member.digestValue)) {
            rejectOdfSignature(Rejected.MEMBER_DIGEST_MISMATCH)
        }
        return OdfAuthenticatedMember(
            name = member.name,
            canonicalization = member.canonicalization?.uri,
        )
    }

    private fun parseXml(bytes: ByteArray): XmlDocument {
        if (bytes.size > xmlLimits.maxInputBytes) rejectOdfSignature(Rejected.MEMBER_INPUT_LIMIT)
        return XmlOctetInput.read(bytes, xmlLimits, checkpoint)
    }

    private fun snapshot(document: XmlDocument, isSignature: Boolean): XmlSnapshot {
        val ids =
            if (isSignature) {
                listOf(XmlIdRegistration(namespaceUri = "", localName = "Id"))
            } else {
                emptyList()
            }
        val policy = XmlIdPolicy(ids, limits = referenceLimits, checkpoint = checkpoint)
        return XmlSnapshot.fromDocument(
            document = document,
            idPolicy = policy,
            limits = xmlLimits,
            work = work,
        )
    }
}
