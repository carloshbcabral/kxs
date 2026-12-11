package kotlinxmlsigner.privatecoverage.signaturegap

import java.security.PublicKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.creation.AppendCanonicalLedger
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection

private const val DIGEST_EVENT = "digest"
private const val VERIFY_EVENT = "verify"
private const val LEDGER_TOTAL_BYTES = 9
private const val LEDGER_PREPARATION_REMAINING = 7
private const val LEDGER_NEW_BYTES = 3
private const val LEDGER_OLD_BYTES = 4
private const val LEDGER_NEW_FINISH_SPENT = 5L
private const val DELEGATE_CALLS = 3
private const val CAPTURE_CHECKPOINT = 3
private const val SIGNATURE_MARKER: Byte = 7
private const val DIGEST_MARKER: Byte = 3
private const val SIGNED_INFO_FIRST_MARKER: Byte = 4
private const val SIGNED_INFO_LAST_MARKER: Byte = 5
private const val OLD_FIRST_MARKER: Byte = 6
private const val OLD_SECOND_MARKER: Byte = 7
private const val OLD_THIRD_MARKER: Byte = 8
private const val OLD_LAST_MARKER: Byte = 9
private const val MUTATED_SOURCE_MARKER: Byte = 9
private const val MUTATED_CAPTURE_MARKER: Byte = 8

/** Observes forwarding only. Empty digest/false verification confer no cryptographic credit. */
private class AppendLedgerObserver : SignatureCrypto {
    val events: MutableList<String> = ArrayList()
    val digests: MutableList<ByteArray> = ArrayList()
    val verifications: MutableList<AppendLedgerVerification> = ArrayList()

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        events.add(DIGEST_EVENT)
        digests.add(canonicalBytes.copyOf())
        return byteArrayOf()
    }

    override fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        events.add(VERIFY_EVENT)
        verifications.add(
            AppendLedgerVerification(
                key = key,
                signedInfo = signedInfo.copyOf(),
                signatureValue = signatureValue.copyOf(),
                method = method,
            ),
        )
        return false
    }
}

private data class AppendLedgerVerification(
    val key: PublicKey,
    val signedInfo: ByteArray,
    val signatureValue: ByteArray,
    val method: SignatureMethod,
)

internal suspend fun GapSuite.appendLedgerCases(inputs: GapInputs) {
    appendLedgerTransactionCases(inputs)
    appendLedgerReservationCases()
    appendLedgerCompletionCases()
    appendLedgerCaptureCases(inputs)
}

private suspend fun GapSuite.appendLedgerTransactionCases(inputs: GapInputs) {
    appendLedgerExactCase(inputs)
    appendLedgerOverrunCases(inputs)
}

private suspend fun GapSuite.appendLedgerExactCase(inputs: GapInputs) {
    case("SG053") {
        val observer = AppendLedgerObserver()
        val ledger = AppendCanonicalLedger(LEDGER_TOTAL_BYTES, observer, checkpoint)
        val key = inputs.appendPublicKey()
        val signature = byteArrayOf(SIGNATURE_MARKER)
        check(ledger.allowance == LEDGER_TOTAL_BYTES && ledger.spent == 0L)
        check(ledger.digest(byteArrayOf(1, 2)).isEmpty())
        check(ledger.allowance == LEDGER_PREPARATION_REMAINING && ledger.spent == 2L)
        ledger.reserve(newBytes = LEDGER_NEW_BYTES.toLong(), oldBytes = LEDGER_OLD_BYTES.toLong())
        check(ledger.allowance == LEDGER_NEW_BYTES)
        check(ledger.digest(byteArrayOf(DIGEST_MARKER)).isEmpty())
        check(ledger.allowance == 2 && ledger.spent == LEDGER_NEW_BYTES.toLong())
        check(
            !ledger.verify(
                key = key,
                signedInfo = byteArrayOf(SIGNED_INFO_FIRST_MARKER, SIGNED_INFO_LAST_MARKER),
                signatureValue = signature,
                method = SignatureMethod.RSA_SHA256,
            ),
        )
        check(ledger.allowance == 0 && ledger.spent == LEDGER_NEW_FINISH_SPENT)
        ledger.finishNew()
        check(ledger.allowance == LEDGER_OLD_BYTES)
        ledger.charge(
            byteArrayOf(OLD_FIRST_MARKER, OLD_SECOND_MARKER, OLD_THIRD_MARKER, OLD_LAST_MARKER),
        )
        check(ledger.allowance == 0 && ledger.spent == LEDGER_TOTAL_BYTES.toLong())
        ledger.finishOld()
        check(ledger.allowance == 0 && ledger.spent == LEDGER_TOTAL_BYTES.toLong())
        check(
            observer.events == listOf(DIGEST_EVENT, DIGEST_EVENT, VERIFY_EVENT),
        )
        check(observer.digests[0].contentEquals(byteArrayOf(1, 2)))
        check(observer.digests[1].contentEquals(byteArrayOf(DIGEST_MARKER)))
        val call = observer.verifications.single()
        check(call.key === key && call.method == SignatureMethod.RSA_SHA256)
        check(
            call.signedInfo.contentEquals(
                byteArrayOf(SIGNED_INFO_FIRST_MARKER, SIGNED_INFO_LAST_MARKER),
            ),
        )
        check(call.signatureValue.contentEquals(signature))
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) { ledger.charge(byteArrayOf()) }
        check(
            ledger.spent == LEDGER_TOTAL_BYTES.toLong() && observer.events.size == DELEGATE_CALLS,
        )
    }
}

private suspend fun GapSuite.appendLedgerOverrunCases(inputs: GapInputs) {
    case("SG054") {
        val observer = AppendLedgerObserver()
        val ledger = AppendCanonicalLedger(-1, observer, checkpoint)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) { ledger.allowance }
        check(ledger.spent == 0L && observer.events.isEmpty())
    }
    case("SG055") {
        val observer = AppendLedgerObserver()
        val ledger = AppendCanonicalLedger(2, observer, checkpoint)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.digest(byteArrayOf(1, 2, DIGEST_MARKER))
        }
        check(ledger.spent == 0L && ledger.allowance == 2 && observer.events.isEmpty())
        ledger.reserve(newBytes = 1L, oldBytes = 1L)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.verify(
                key = inputs.appendPublicKey(),
                signedInfo = byteArrayOf(1, 2),
                signatureValue = byteArrayOf(DIGEST_MARKER),
                method = SignatureMethod.RSA_SHA256,
            )
        }
        check(ledger.spent == 0L && ledger.allowance == 1 && observer.events.isEmpty())
    }
}

private suspend fun GapSuite.appendLedgerReservationCases() {
    case("SG056") {
        val ledger = AppendCanonicalLedger(2, AppendLedgerObserver(), checkpoint)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = -1L, oldBytes = 0L)
        }
        check(ledger.spent == 0L && ledger.allowance == 2)
        ledger.reserve(newBytes = 1L, oldBytes = 1L)
        check(ledger.allowance == 1)
    }
    case("SG057") {
        val ledger = AppendCanonicalLedger(2, AppendLedgerObserver(), checkpoint)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = 0L, oldBytes = -1L)
        }
        check(ledger.spent == 0L && ledger.allowance == 2)
        ledger.reserve(newBytes = 1L, oldBytes = 1L)
        check(ledger.allowance == 1)
    }
    case("SG058") {
        val ledger = AppendCanonicalLedger(1, AppendLedgerObserver(), checkpoint)
        ledger.reserve(newBytes = 0L, oldBytes = 0L)
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = 0L, oldBytes = 0L)
        }
        ledger.finishNew()
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = 0L, oldBytes = 0L)
        }
        ledger.finishOld()
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = 0L, oldBytes = 0L)
        }
        check(ledger.spent == 0L && ledger.allowance == 0)
    }
    case("SG059") {
        val ledger = AppendCanonicalLedger(LEDGER_NEW_BYTES, AppendLedgerObserver(), checkpoint)
        ledger.charge(byteArrayOf(1))
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = LEDGER_NEW_BYTES.toLong(), oldBytes = 0L)
        }
        check(ledger.spent == 1L && ledger.allowance == 2)
        ledger.reserve(newBytes = 2L, oldBytes = 0L)
        check(ledger.allowance == 2)
    }
    case("SG060") {
        val ledger = AppendCanonicalLedger(4, AppendLedgerObserver(), checkpoint)
        ledger.charge(byteArrayOf(1))
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            ledger.reserve(newBytes = 2L, oldBytes = 2L)
        }
        check(ledger.spent == 1L && ledger.allowance == LEDGER_NEW_BYTES)
        ledger.reserve(newBytes = 2L, oldBytes = 1L)
        check(ledger.allowance == 2)
    }
}

private suspend fun GapSuite.appendLedgerCompletionCases() {
    case("SG061") {
        val ledger = AppendCanonicalLedger(0, AppendLedgerObserver(), checkpoint)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishNew() }
        ledger.reserve(newBytes = 0L, oldBytes = 0L)
        ledger.finishNew()
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishNew() }
        ledger.finishOld()
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishNew() }
    }
    case("SG062") {
        val ledger = AppendCanonicalLedger(1, AppendLedgerObserver(), checkpoint)
        ledger.reserve(newBytes = 1L, oldBytes = 0L)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishNew() }
        check(ledger.allowance == 1 && ledger.spent == 0L)
        ledger.charge(byteArrayOf(1))
        ledger.finishNew()
        ledger.finishOld()
    }
    case("SG063") {
        val ledger = AppendCanonicalLedger(0, AppendLedgerObserver(), checkpoint)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishOld() }
        ledger.reserve(newBytes = 0L, oldBytes = 0L)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishOld() }
        ledger.finishNew()
        ledger.finishOld()
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishOld() }
    }
    case("SG064") {
        val ledger = AppendCanonicalLedger(1, AppendLedgerObserver(), checkpoint)
        ledger.reserve(newBytes = 0L, oldBytes = 1L)
        ledger.finishNew()
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.finishOld() }
        check(ledger.allowance == 1 && ledger.spent == 0L)
        ledger.charge(byteArrayOf(1))
        ledger.finishOld()
        check(ledger.allowance == 0 && ledger.spent == 1L)
    }
}

private suspend fun GapSuite.appendLedgerCaptureCases(inputs: GapInputs) {
    case("SG065") {
        val observer = AppendLedgerObserver()
        val ledger = AppendCanonicalLedger(2, observer, checkpoint)
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.takeSignedInfo() }
        val signedInfo = byteArrayOf(1, 2)
        check(
            !ledger.verify(
                key = inputs.appendPublicKey(),
                signedInfo = signedInfo,
                signatureValue = byteArrayOf(DIGEST_MARKER),
                method = SignatureMethod.RSA_SHA256,
            ),
        )
        signedInfo[0] = MUTATED_SOURCE_MARKER
        val captured = ledger.takeSignedInfo()
        check(captured !== signedInfo && captured.contentEquals(byteArrayOf(1, 2)))
        captured[1] = MUTATED_CAPTURE_MARKER
        check(observer.verifications.single().signedInfo.contentEquals(byteArrayOf(1, 2)))
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.takeSignedInfo() }
        check(ledger.spent == 2L && observer.events == listOf(VERIFY_EVENT))
    }
    case("SG066") {
        appendLedgerCancellationBefore(inputs)
        appendLedgerAfterDebitCancel(inputs, stopAt = 2)
        appendLedgerAfterDebitCancel(inputs, stopAt = CAPTURE_CHECKPOINT)
    }
}

private fun appendLedgerCancellationBefore(inputs: GapInputs) {
    val job = Job()
    job.cancel()
    val observer = AppendLedgerObserver()
    val ledger = AppendCanonicalLedger(2, observer) { job.ensureActive() }
    expectAppendCancellation { ledger.digest(byteArrayOf(1)) }
    expectAppendCancellation {
        ledger.verify(
            key = inputs.appendPublicKey(),
            signedInfo = byteArrayOf(2),
            signatureValue = byteArrayOf(DIGEST_MARKER),
            method = SignatureMethod.RSA_SHA256,
        )
    }
    check(ledger.spent == 0L && observer.events.isEmpty())
}

private fun appendLedgerAfterDebitCancel(inputs: GapInputs, stopAt: Int) {
    val job = Job()
    val observer = AppendLedgerObserver()
    var calls = 0
    var isArmed = true
    val ledger =
        AppendCanonicalLedger(2, observer) {
            if (isArmed) {
                calls++
                if (calls == stopAt) job.cancel()
                job.ensureActive()
            }
        }
    expectAppendCancellation {
        ledger.verify(
            key = inputs.appendPublicKey(),
            signedInfo = byteArrayOf(1, 2),
            signatureValue = byteArrayOf(DIGEST_MARKER),
            method = SignatureMethod.RSA_SHA256,
        )
    }
    check(calls == stopAt && ledger.spent == 2L && observer.events.isEmpty())
    isArmed = false
    check(ledger.allowance == 0)
    if (stopAt == 2) {
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.takeSignedInfo() }
    } else {
        check(ledger.takeSignedInfo().contentEquals(byteArrayOf(1, 2)))
        expectShape(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { ledger.takeSignedInfo() }
    }
}

private fun expectAppendCancellation(action: () -> Unit) {
    try {
        action()
    } catch (_: CancellationException) {
        return
    }
    error("Expected owned-job cancellation before delegate invocation.")
}
