package kotlinxmlsigner.verification

import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.reference.XmlReferenceException

/**
 * Exact semantic rejections are separate from crashes, arbitrary exceptions and missing results.
 */
internal object XmlSelectionProbeEvaluation {
    suspend fun evaluate(vector: XmlSelectionVector): XmlSelectionProbeRow {
        val hasOutput = AtomicBoolean()
        return try {
            success(vector = vector, hasOutput = hasOutput)
        } catch (failure: XmlReferenceException) {
            rejection(
                vector = vector,
                reason = failure.reason.name,
                safe = safeReference(failure),
                hasOutput = hasOutput.get(),
            )
        } catch (failure: XmlProcessingException) {
            rejection(
                vector = vector,
                reason = failure.reason.name,
                safe = safeDocument(failure),
                hasOutput = hasOutput.get(),
            )
        } catch (failure: CanonicalOutputLimitExceeded) {
            rejection(
                vector = vector,
                reason = XmlRejection.OUTPUT_LIMIT.name,
                safe = safeOutput(failure),
                hasOutput = hasOutput.get(),
            )
        } catch (failure: CancellationException) {
            throw failure
        } catch (_: Exception) {
            XmlSelectionProbeRow(
                id = vector.id,
                status = "FAIL",
                actualOutcome = "UNEXPECTED_EXCEPTION",
            )
        }
    }

    private suspend fun success(
        vector: XmlSelectionVector,
        hasOutput: AtomicBoolean,
    ): XmlSelectionProbeRow {
        val session =
            XmlSelectionProbeSession.create(vector = vector, context = currentCoroutineContext())
        prepare(session)
        val output = session.write()
        hasOutput.set(true)
        check(vector.expected.outcome == "BYTES") { "The fixture required a rejection." }
        XmlSelectionProbeChecks.bytes(expected = vector.expected, output = output)
        session.observations.add("allCanonicalByteMetadataMatched")
        XmlSelectionProbeChecks.assertions(session)
        XmlSelectionProbeChecks.outputOwnership(session = session, first = output)
        return XmlSelectionProbeRow(
            id = vector.id,
            status = "PASS",
            actualOutcome = "BYTES",
            observations = session.observations.toList(),
        )
    }

    private fun prepare(session: XmlSelectionProbeSession): Unit {
        val operation = session.vector.assertions.operation.kind
        if (operation == "MUTATE_INPUT_POLICY_AND_KEY_COLLECTIONS_AFTER_FREEZE") {
            XmlSelectionProbeMutation.apply(session)
        } else {
            check(
                operation == null || operation == "TRANSFORM_KEY_FROM_FRESH_PARSE_OF_IDENTICAL_XML",
            )
        }
        session.transform(foreign = operation == "TRANSFORM_KEY_FROM_FRESH_PARSE_OF_IDENTICAL_XML")
        session.requireLocation()
    }

    private fun rejection(
        vector: XmlSelectionVector,
        reason: String,
        safe: Boolean,
        hasOutput: Boolean,
    ): XmlSelectionProbeRow {
        val expected = vector.expected
        val isMatched = expected.outcome == "REJECT" && expected.reason == reason
        val isOutputGuardSatisfied = expected.hasNoPartialOutput && !hasOutput
        val isDiagnosticsGuardSatisfied = expected.hasSafeDiagnostics && safe
        return XmlSelectionProbeRow(
            id = vector.id,
            status =
                if (isMatched && isOutputGuardSatisfied && isDiagnosticsGuardSatisfied) {
                    "PASS"
                } else {
                    "FAIL"
                },
            actualOutcome = "REJECT",
            reason = reason,
            observations =
                listOf(
                    if (hasOutput) "unexpectedOutputReturned" else "noOutputReturned",
                    if (safe) "safeDiagnosticsChecked" else "unsafeDiagnostics",
                    if (isMatched) "exactReasonMatched" else "reasonMismatch",
                ),
        )
    }

    private fun safeReference(failure: XmlReferenceException): Boolean =
        failure.message == "XML reference rejected: ${failure.reason.name}." && clean(failure)

    private fun safeDocument(failure: XmlProcessingException): Boolean =
        failure.message == "XML document rejected: ${failure.reason.name}." && clean(failure)

    private fun safeOutput(failure: CanonicalOutputLimitExceeded): Boolean =
        failure.message == "The canonical output byte limit was exceeded." && clean(failure)

    private fun clean(failure: Exception): Boolean =
        failure.cause == null && failure.suppressed.isEmpty()
}
