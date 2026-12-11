package kotlinxmlsigner.verification

import at.asitplus.awesn1.Asn1Exception
import java.security.GeneralSecurityException
import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection
import kotlinxmlsigner.evidence.timestamp.response.responseNative
import kotlinxmlsigner.evidence.timestamp.response.responseSecurity

private const val RESPONSE_FAILURE_CASES: Int = 8
private const val RESPONSE_CAUSE_BOUNDARY: Int = 64
private const val RESPONSE_DIAGNOSTIC: String = "Synthetic untrusted native diagnostic."
private const val RESPONSE_CHAIN_MESSAGE: String = "Native response failure cause chain is invalid."

private enum class ResponseFailurePath {
    NATIVE,
    SECURITY;

    fun wrap(cause: Throwable): Throwable =
        when (this) {
            NATIVE -> Asn1Exception(RESPONSE_DIAGNOSTIC, cause)
            SECURITY -> GeneralSecurityException(RESPONSE_DIAGNOSTIC, cause)
        }

    fun invoke(failure: Throwable): Unit =
        when (this) {
            NATIVE -> responseNative(TimestampResponseRejection.INVALID_DER) { throw failure }
            SECURITY -> responseSecurity(TimestampResponseRejection.INVALID_DER) { throw failure }
        }

    fun thrown(failure: Throwable): Throwable =
        runCatching { invoke(failure) }.exceptionOrNull()
            ?: error("A failing boundary returned successfully.")

    fun chain(nodes: Int): Throwable {
        var cause: Throwable = IllegalArgumentException(RESPONSE_DIAGNOSTIC)
        repeat(nodes - 1) { cause = wrap(cause) }
        return cause
    }
}

/** Host-only controls for internal response failures, excluded from the public ART corpus. */
internal object ResponseNativeFailureProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit {
        require(arguments.isEmpty()) { "The response native failure probe accepts no arguments." }
        val rows =
            ResponseFailureCases.all().mapIndexed { index, operation ->
                val isPassed =
                    try {
                        ResponseFailurePath.entries.forEach(operation)
                        true
                    } catch (_: Exception) {
                        false
                    }
                val id = "Q" + (index + 1).toString().padStart(length = 3, padChar = '0')
                TimestampProbeResult(
                    id = id,
                    status = if (isPassed) TS_PASS else TS_FAIL,
                    observation = if (isPassed) "MATCH" else "BOUNDARY_CONTROL_FAILED",
                )
            }
        check(rows.size == RESPONSE_FAILURE_CASES) { "Response failure corpus is incomplete." }
        val serialized =
            rows.joinToString(",") {
                """{"id":"${it.id}","status":"${it.status}","observation":"${it.observation}"}"""
            }
        val isAllPassed = rows.all { it.status == TS_PASS }
        System.out.println(
            """{"completed":true,"allPassed":$isAllPassed,"matrix":"timestamp-response-native-failures-v1","matrixSha256":"e7d8bbececea35fa2c38583e16a13e46ed4295083676fb4fe078e736f6b5ca23","scope":"host-only internal failure boundary","cases":[$serialized]}""",
        )
        check(isAllPassed) { "Response failure boundaries failed." }
    }
}

private object ResponseFailureCases {
    fun all(): List<(ResponseFailurePath) -> Unit> =
        listOf(
            ::ordinary,
            ::structured,
            ::fatal,
            ::cancellation,
            ::cyclic,
            ::boundary,
            ::application,
            ::nestedPriority,
        )

    private fun ordinary(path: ResponseFailurePath): Unit {
        safeRejection(path.thrown(path.wrap(IllegalArgumentException(RESPONSE_DIAGNOSTIC))))
        if (path == ResponseFailurePath.NATIVE) {
            safeRejection(path.thrown(IllegalArgumentException(RESPONSE_DIAGNOSTIC)))
        }
    }

    private fun structured(path: ResponseFailurePath): Unit {
        val expected = TimestampResponseException(TimestampResponseRejection.POLICY_LIMIT)
        check(path.thrown(expected) === expected)
        check(path.thrown(path.wrap(expected)) === expected)
    }

    private fun fatal(path: ResponseFailurePath): Unit {
        val expected = AssertionError(RESPONSE_DIAGNOSTIC)
        check(path.thrown(expected) === expected)
        check(path.thrown(path.wrap(expected)) === expected)
    }

    private fun cancellation(path: ResponseFailurePath): Unit {
        val expected = CancellationException(RESPONSE_DIAGNOSTIC)
        check(path.thrown(expected) === expected)
        check(path.thrown(path.wrap(expected)) === expected)
    }

    private fun cyclic(path: ResponseFailurePath): Unit {
        val first = IllegalArgumentException(RESPONSE_DIAGNOSTIC)
        val second = IllegalArgumentException(RESPONSE_DIAGNOSTIC, first)
        first.initCause(second)
        invalidChain(path.thrown(path.wrap(first)))
    }

    private fun boundary(path: ResponseFailurePath): Unit {
        safeRejection(path.thrown(path.chain(RESPONSE_CAUSE_BOUNDARY)))
        invalidChain(path.thrown(path.chain(RESPONSE_CAUSE_BOUNDARY + 1)))
    }

    private fun application(path: ResponseFailurePath): Unit {
        val expected = IllegalStateException(RESPONSE_DIAGNOSTIC)
        check(path.thrown(expected) === expected)
    }

    private fun nestedPriority(path: ResponseFailurePath): Unit {
        val fatal = AssertionError(RESPONSE_DIAGNOSTIC)
        val cancellation = CancellationException(RESPONSE_DIAGNOSTIC)
        for (expected in listOf(fatal, cancellation)) {
            val own = TimestampResponseException(TimestampResponseRejection.POLICY_LIMIT)
            own.initCause(expected)
            check(path.thrown(path.wrap(own)) === expected)
        }
    }

    private fun safeRejection(actual: Throwable): Unit {
        check(actual is TimestampResponseException)
        check(actual.reason == TimestampResponseRejection.INVALID_DER)
        check(actual.message == "Timestamp response rejected: INVALID_DER.")
        check(actual.cause == null && actual.suppressed.isEmpty())
    }

    private fun invalidChain(actual: Throwable): Unit {
        check(actual is IllegalStateException && actual.message == RESPONSE_CHAIN_MESSAGE)
        check(actual.cause == null && actual.suppressed.isEmpty())
    }
}
