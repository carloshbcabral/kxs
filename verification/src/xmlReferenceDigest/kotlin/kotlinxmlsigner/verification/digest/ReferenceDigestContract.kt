package kotlinxmlsigner.verification.digest

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.signature.SignatureReferenceValidator
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTransform
import kotlinxmlsigner.internal.signature.SignatureTree

private const val BASE64 = "http://www.w3.org/2000/09/xmldsig#base64"
private const val SOURCE = "<item a='1'>QU L/</item>"

private enum class Form(val bytes: ByteArray) {
    XML("""<item a="1">QU L/</item>""".encodeToByteArray()),
    BINARY(byteArrayOf(65, 66, -1)),
}

private enum class Outcome {
    MATCH,
    MISMATCH,
    OTHER_INDEX,
    SHORT,
    CANCEL,
}

/** Observe exact input and dispatch order without implementing a cryptographic primitive. */
private fun exercise(form: Form, outcome: Outcome) {
    var calls = 0
    var checkpointsAfterDigest = 0
    val cancellation = CancellationException("Stopped after digest comparison")
    val work =
        XmlSelectionWork(XmlReferenceLimits()) {
            if (calls != 0) {
                checkpointsAfterDigest++
                if (outcome == Outcome.CANCEL) throw cancellation
            }
        }
    val snapshot = XmlSnapshot.prepare(SOURCE, work = work)
    val root = snapshot.rootKey
    val transforms =
        if (form == Form.BINARY) listOf(SignatureTransform(root, BASE64)) else emptyList()
    val reference =
        SignatureReference(
            element = root,
            uri = "",
            parsed = XmlReferenceSelection.describe(present = true, value = "", work = work),
            type = null,
            transforms = transforms,
            digestValue = ByteArray(32) { it.toByte() },
        )
    val digest = ReferenceDigestMatcher { actual, expected ->
        calls++
        check(calls == 1)
        check(actual.contentEquals(form.bytes))
        check(expected.contentEquals(ByteArray(32) { it.toByte() }))
        outcome != Outcome.MISMATCH
    }
    val maximum = form.bytes.size - if (outcome == Outcome.SHORT) 1 else 0
    val limits = SignatureOperationLimits(maxReferenceBytes = maximum)
    val projection =
        SignatureProjectionRequest(
            root,
            0,
            CanonicalProjectionBudget(CanonicalProjectionLimits()) {},
        )
    val validator =
        SignatureReferenceValidator(
            SignatureTree(snapshot, work),
            SignatureCanonicalWork(limits, Int.MAX_VALUE, work),
            digest,
            projection,
        )
    val result =
        try {
            validator.check(reference, index = if (outcome == Outcome.OTHER_INDEX) 1 else 0)
        } catch (failure: CancellationException) {
            check(outcome == Outcome.CANCEL && failure === cancellation)
            check(calls == 1 && checkpointsAfterDigest == 1)
            return
        }
    check(outcome != Outcome.CANCEL && result.reference === reference)
    if (outcome == Outcome.SHORT) {
        check(calls == 0 && result.state == SignatureCheckState.NOT_EVALUATED)
        check(result.failure == SignatureFailure.Shape(SignatureRejection.REFERENCE_BYTES_LIMIT))
        check(result.projection == null && result.selection == null)
        return
    }
    check(calls == 1 && checkpointsAfterDigest == 1 && result.failure == null)
    val valid = outcome != Outcome.MISMATCH
    check(result.state == if (valid) SignatureCheckState.VALID else SignatureCheckState.INVALID)
    if (form == Form.XML) {
        check(result.selection?.snapshot === snapshot && result.canonicalization != null)
    } else {
        check(result.selection == null && result.canonicalization == null)
    }
    if (form == Form.XML && outcome == Outcome.MATCH) {
        val receipt = checkNotNull(result.projection)
        check(receipt.root != null && receipt.hasNode(root))
    } else {
        check(result.projection == null)
    }
}

public fun main() {
    for (form in Form.entries) {
        for (outcome in Outcome.entries) exercise(form, outcome)
    }
    println("Checked canonical and decoded reference inputs, limits, projections and cancellation.")
}
