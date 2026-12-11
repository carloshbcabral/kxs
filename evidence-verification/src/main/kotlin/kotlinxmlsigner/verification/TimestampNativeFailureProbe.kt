package kotlinxmlsigner.verification

import at.asitplus.awesn1.Asn1Exception
import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.evidence.timestamp.TimestampRequestException
import kotlinxmlsigner.evidence.timestamp.TimestampRequestRejection
import kotlinxmlsigner.evidence.timestamp.requestNative

private const val NATIVE_FAILURE_COUNT: Int = 6
private const val NATIVE_CAUSE_CAP: Int = 64
private const val NATIVE_CAUSE_OVERFLOW: Int = 65
private const val NATIVE_SYNTHETIC_MESSAGE: String = "Synthetic native diagnostic."
private const val NATIVE_INVALID_CHAIN: String = "Native request failure cause chain is invalid."

/** Host-only internal failure-boundary controls, separate from the public75-case Android corpus. */
internal object TimestampNativeFailureProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit {
        require(arguments.isEmpty()) { "The native failure probe accepts no arguments." }
        val report = runTimestampNativeFailureProbe()
        System.out.println(report)
        check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
            "Timestamp native failure corpus failed."
        }
    }
}

private object TimestampNativeCases {
    fun all(): List<Pair<String, () -> Unit>> =
        listOf(
            "F001" to ::ordinaryFailure,
            "F002" to ::ownFailure,
            "F003" to ::wrappedFatal,
            "F004" to ::wrappedCancellation,
            "F005" to ::cyclicFailure,
            "F006" to ::chainBoundary,
        )

    private fun ordinaryFailure(): Unit {
        TimestampNativeAssertions.rejection(
            Asn1Exception(
                NATIVE_SYNTHETIC_MESSAGE,
                IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE),
            ),
        )
        TimestampNativeAssertions.rejection(IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE))
    }

    private fun ownFailure(): Unit {
        val expected = TimestampRequestException(TimestampRequestRejection.POLICY_LIMIT)
        TimestampNativeAssertions.ownReason(expected, expected)
        TimestampNativeAssertions.ownReason(
            Asn1Exception(IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, expected)),
            expected,
        )
    }

    private fun wrappedFatal(): Unit {
        val expected = AssertionError(NATIVE_SYNTHETIC_MESSAGE)
        TimestampNativeAssertions.fatal(
            Asn1Exception(IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, expected)),
            expected,
        )
        TimestampNativeAssertions.fatal(
            IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, Asn1Exception(expected)),
            expected,
        )
    }

    private fun wrappedCancellation(): Unit {
        val expected = CancellationException(NATIVE_SYNTHETIC_MESSAGE)
        TimestampNativeAssertions.cancellation(
            Asn1Exception(IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, expected)),
            expected,
        )
        TimestampNativeAssertions.cancellation(
            IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, Asn1Exception(expected)),
            expected,
        )
    }

    private fun cyclicFailure(): Unit {
        val first = IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE)
        val second = IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE, first)
        first.initCause(second)
        TimestampNativeAssertions.invalidChain(Asn1Exception(first))
    }

    private fun chainBoundary(): Unit {
        TimestampNativeAssertions.rejection(TimestampNativeAssertions.chain(NATIVE_CAUSE_CAP))
        TimestampNativeAssertions.invalidChain(
            TimestampNativeAssertions.chain(NATIVE_CAUSE_OVERFLOW),
        )
    }
}

private object TimestampNativeAssertions {
    fun rejection(failure: Throwable): Unit {
        try {
            requestNative<Unit>(TimestampRequestRejection.INVALID_DER) { throw failure }
        } catch (actual: TimestampRequestException) {
            check(
                actual.reason == TimestampRequestRejection.INVALID_DER && timestampIsSafe(actual),
            ) {
                "Ordinary native failure lost its safe category."
            }
            return
        }
        error("Expected a safe native failure rejection.")
    }

    fun ownReason(failure: Throwable, expected: TimestampRequestException): Unit {
        try {
            requestNative<Unit>(TimestampRequestRejection.INVALID_DER) { throw failure }
        } catch (actual: TimestampRequestException) {
            check(actual === expected && timestampIsSafe(actual)) {
                "Own timestamp failure identity or reason was replaced."
            }
            return
        }
        error("Expected the original timestamp failure.")
    }

    fun fatal(failure: Throwable, expected: AssertionError): Unit {
        try {
            requestNative<Unit>(TimestampRequestRejection.INVALID_DER) { throw failure }
        } catch (actual: AssertionError) {
            check(actual === expected) { "Wrapped fatal error identity was replaced." }
            return
        }
        error("Expected wrapped fatal error propagation.")
    }

    fun cancellation(failure: Throwable, expected: CancellationException): Unit {
        try {
            requestNative<Unit>(TimestampRequestRejection.INVALID_DER) { throw failure }
        } catch (actual: CancellationException) {
            check(actual === expected) { "Wrapped cancellation identity was replaced." }
            return
        }
        error("Expected wrapped cancellation propagation.")
    }

    fun invalidChain(failure: Throwable): Unit {
        try {
            requestNative<Unit>(TimestampRequestRejection.INVALID_DER) { throw failure }
        } catch (actual: IllegalStateException) {
            check(actual.message == NATIVE_INVALID_CHAIN) { "Unexpected native chain failure." }
            check(actual.cause == null && actual.suppressed.isEmpty()) {
                "Invalid native chain exposed nested diagnostics."
            }
            return
        }
        error("Expected a safe invalid-chain failure.")
    }

    fun chain(nodes: Int): Throwable {
        require(nodes >= 2) { "Native chain fixture requires a native outer wrapper." }
        var cause: Throwable = IllegalArgumentException(NATIVE_SYNTHETIC_MESSAGE)
        repeat(nodes - 1) { cause = Asn1Exception(NATIVE_SYNTHETIC_MESSAGE, cause) }
        return cause
    }
}

private fun nativeFailureResult(id: String, operation: () -> Unit): TimestampProbeResult =
    try {
        operation()
        TimestampProbeResult(id = id, status = TS_PASS, observation = "MATCH")
    } catch (failure: CancellationException) {
        throw failure
    } catch (failure: TimestampRequestException) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = failure.reason.name)
    } catch (_: Asn1Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNHANDLED_NATIVE")
    } catch (_: Exception) {
        TimestampProbeResult(id = id, status = TS_FAIL, observation = "UNEXPECTED_EXCEPTION")
    }

/** Calls internal helpers compiled in this host module; it is not a public product/ART API. */
internal fun runTimestampNativeFailureProbe(): String {
    val results =
        TimestampNativeCases.all().map { (id, operation) -> nativeFailureResult(id, operation) }
    val requiredIds =
        (1..NATIVE_FAILURE_COUNT).map { "F" + it.toString().padStart(length = 3, padChar = '0') }
    check(results.size == NATIVE_FAILURE_COUNT && results.map { it.id } == requiredIds) {
        "Incomplete timestamp native failure corpus."
    }
    val rows =
        results.joinToString(",") {
            """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
        }
    val isAllPassed = results.all { it.status == TS_PASS }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"timestamp-native-failures-v1","scope":"host-only internal failure boundary","cases":[$rows]}"""
}
