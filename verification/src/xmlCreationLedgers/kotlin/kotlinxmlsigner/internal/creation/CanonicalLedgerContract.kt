package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

private object Token

private val limit = SignatureRejection.CANONICAL_BYTES_LIMIT
private val invalidPhase = SignatureRejection.SIGNATURE_PROCESSING_FAILURE

private fun rejected(reason: SignatureRejection, operation: () -> Unit) {
    try {
        operation()
    } catch (failure: SignatureOperationException) {
        check(failure.reason == reason)
        return
    }
    error("Missing rejection $reason")
}

private fun cancelled(signal: CancellationException, operation: () -> Unit) {
    try {
        operation()
    } catch (failure: CancellationException) {
        check(failure === signal)
        return
    }
    error("Cancellation was lost")
}

/** Synthetic dispatch observer. No hashing, verification or key access. */
private class Observer : CreationOperations<Token> {
    val input = byteArrayOf(1, 2)
    val expectedBytes = byteArrayOf(3)
    val signature = byteArrayOf(4)
    val algorithm = SignatureMethod.ECDSA_SHA384
    var onCall: () -> Unit = {}
    var digests = 0
    var comparisons = 0
    var verifications = 0
    var result = false

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        check(canonicalBytes === input)
        digests++
        onCall()
        return expectedBytes
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        check(canonicalBytes === input && expected === expectedBytes)
        comparisons++
        onCall()
        return result
    }

    override fun verify(
        key: Token,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(key === Token && signatureValue === signature && method == algorithm)
        check(signedInfo === input)
        verifications++
        onCall()
        return result
    }
}

private fun checkCreation() {
    val observer = Observer()
    val budget = CreationCanonicalBudget(4, observer) {}
    observer.onCall = { check(budget.remainingBytes == 2) }
    check(budget.digest(observer.input) === observer.expectedBytes)
    observer.onCall = { check(budget.remainingBytes == 0) }
    check(!budget.verify(Token, observer.input, observer.signature, observer.algorithm))
    rejected(limit) { budget.digest(observer.input) }
    rejected(limit) { budget.verify(Token, observer.input, observer.signature, observer.algorithm) }
    check(budget.remainingBytes == 0 && observer.digests == 1 && observer.verifications == 1)
}

private fun checkAppend() {
    val observer = Observer()
    val ledger = AppendCanonicalLedger(12, observer) {}
    rejected(invalidPhase) { ledger.finishNew() }
    rejected(invalidPhase) { ledger.finishOld() }
    rejected(invalidPhase) { ledger.takeSignedInfo() }
    observer.onCall = { check(ledger.spent == 2L && ledger.allowance == 10) }
    check(ledger.digest(observer.input) === observer.expectedBytes)
    rejected(limit) { ledger.reserve(-1, 1) }
    rejected(limit) { ledger.reserve(1, -1) }
    rejected(limit) { ledger.reserve(Long.MAX_VALUE, 1) }
    rejected(limit) { ledger.reserve(1, Long.MAX_VALUE) }
    rejected(limit) { ledger.reserve(6, 5) }
    check(ledger.spent == 2L && ledger.allowance == 10)
    ledger.reserve(2, 4)
    rejected(limit) { ledger.reserve(0, 0) }
    rejected(invalidPhase) { ledger.finishNew() }
    rejected(invalidPhase) { ledger.finishOld() }
    rejected(limit) { ledger.charge(ByteArray(3)) }
    check(ledger.spent == 2L && ledger.allowance == 2)
    observer.onCall = {
        check(ledger.spent == 4L && ledger.allowance == 0)
        observer.input.fill(0)
    }
    check(!ledger.verify(Token, observer.input, observer.signature, observer.algorithm))
    val captured = ledger.takeSignedInfo()
    check(captured !== observer.input && captured.contentEquals(byteArrayOf(1, 2)))
    rejected(invalidPhase) { ledger.takeSignedInfo() }
    rejected(limit) { ledger.digest(observer.input) }
    ledger.finishNew()
    rejected(invalidPhase) { ledger.finishNew() }
    rejected(limit) { ledger.reserve(0, 0) }
    check(ledger.allowance == 4)
    ledger.charge(observer.input)
    rejected(invalidPhase) { ledger.finishOld() }
    rejected(limit) { ledger.charge(ByteArray(3)) }
    observer.result = true
    observer.onCall = { check(ledger.spent == 8L && ledger.allowance == 0) }
    check(ledger.verify(Token, observer.input, observer.signature, observer.algorithm))
    check(ledger.takeSignedInfo().contentEquals(byteArrayOf(0, 0)))
    ledger.finishOld()
    rejected(invalidPhase) { ledger.finishOld() }
    rejected(limit) { ledger.reserve(0, 0) }
    rejected(limit) { ledger.charge(ByteArray(0)) }
    rejected(limit) { ledger.digest(observer.input) }
    check(ledger.spent == 8L && ledger.allowance == 0)
    check(observer.digests == 1 && observer.verifications == 2)

    val empty = AppendCanonicalLedger(0, observer) {}
    empty.reserve(0, 0)
    empty.finishNew()
    empty.finishOld()
    rejected(limit) { empty.charge(ByteArray(0)) }
}

private fun checkCancellation() {
    val signal = CancellationException("Stop before dispatch")
    val observer = Observer()
    val creation = CreationCanonicalBudget(2, observer) { throw signal }
    cancelled(signal) { creation.digest(observer.input) }
    check(creation.remainingBytes == 2 && observer.digests == 0)
    for (stop in 1..3) {
        var calls = 0
        var armed = false
        val ledger =
            AppendCanonicalLedger(2, observer) {
                if (armed && ++calls == stop) throw signal
            }
        ledger.reserve(2, 0)
        armed = true
        cancelled(signal) {
            ledger.verify(Token, observer.input, observer.signature, observer.algorithm)
        }
        armed = false
        check(calls == stop && observer.verifications == 0)
        check(ledger.spent == (if (stop == 1) 0L else 2L))
        check(ledger.allowance == (if (stop == 1) 2 else 0))
        if (stop == 3) check(ledger.takeSignedInfo().contentEquals(observer.input))
        rejected(invalidPhase) { ledger.takeSignedInfo() }
    }
}

private fun checkForwarding() {
    for (answer in listOf(true, false)) {
        val observer = Observer()
        observer.result = answer
        var checkpoints = 0
        val budget = CreationCanonicalBudget(2, observer) { checkpoints++ }
        val ledger = AppendCanonicalLedger(4, observer) { checkpoints++ }
        observer.onCall = { check(checkpoints == 1 && budget.remainingBytes == 0) }
        check(budget.matchesDigest(observer.input, observer.expectedBytes) == answer)
        check(checkpoints == 1)
        rejected(limit) { budget.matchesDigest(observer.input, observer.expectedBytes) }
        check(observer.comparisons == 1 && observer.digests == 0)
        ledger.reserve(2, 2)
        checkpoints = 0
        observer.onCall = {
            check(checkpoints == 2 && ledger.spent == 2L && ledger.allowance == 0)
        }
        check(ledger.matchesDigest(observer.input, observer.expectedBytes) == answer)
        check(checkpoints == 2)
        rejected(limit) { ledger.matchesDigest(observer.input, observer.expectedBytes) }
        check(observer.comparisons == 2 && observer.digests == 0)
        ledger.finishNew()
        val signal = CancellationException("Delegate cancellation")
        observer.onCall = { throw signal }
        cancelled(signal) { ledger.matchesDigest(observer.input, observer.expectedBytes) }
        check(ledger.spent == 4L && ledger.allowance == 0)
        check(observer.comparisons == 3 && observer.digests == 0)
        ledger.finishOld()
    }
}

public fun main() {
    checkCreation()
    checkAppend()
    checkCancellation()
    checkForwarding()
    println("Checked creation charges, append phases, capture, cancellation and digest dispatch.")
}
