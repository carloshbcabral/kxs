package kotlinxmlsigner.privatefixtures

import kotlinx.coroutines.CancellationException

private const val CONSTRUCTOR_RUNNER_SENTINEL: String = "control"

internal class ConstructorCase(internal val id: String, private val assertion: () -> Unit) {
    // Explicit per-case FAIL/error aggregation boundary, exercised by CC1-CC6. Cancellation is
    // propagated first and fatal Error is never caught. Revisit if used outside this test runner.
    @Suppress("TooGenericExceptionCaught")
    internal fun evaluate(): ConstructorResult =
        try {
            assertion()
            ConstructorResult(id, null)
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: RuntimeException) {
            ConstructorResult(id, failure)
        }
}

internal data class ConstructorResult(
    internal val id: String,
    internal val error: RuntimeException?,
)

internal fun expectIllegalArgument(operation: () -> Unit): Unit {
    var isRejected = false
    try {
        operation()
    } catch (_: IllegalArgumentException) {
        isRejected = true
    }
    check(isRejected) { "Expected IllegalArgumentException was not thrown." }
}

internal fun expectUnsupportedOperation(operation: () -> Unit): Unit {
    var isRejected = false
    try {
        operation()
    } catch (_: UnsupportedOperationException) {
        isRejected = true
    }
    check(isRejected) { "Expected UnsupportedOperationException was not thrown." }
}

internal fun requireUnmodifiable(values: List<*>): Unit {
    // Deliberate runtime type/protected-mutator assertion for unmodifiable Java output lists.
    // Review this local exception if the helper stops testing rejection of forbidden mutation.
    @Suppress("DontDowncastCollectionTypes")
    check(values is MutableList<*>) { "Expected a Java List exposing its guarded mutator." }
    expectUnsupportedOperation { values.clear() }
}

internal fun constructorRunnerControls(): List<Boolean> =
    listOf(
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) { expectIllegalArgument {} }
            .evaluate()
            .error != null,
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) { expectUnsupportedOperation {} }
            .evaluate()
            .error != null,
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) { check(false) }.evaluate().error != null,
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) {}.evaluate().error == null,
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) {
                expectIllegalArgument {
                    throw UnsupportedOperationException("Wrong exception kind sentinel.")
                }
            }
            .evaluate()
            .error is UnsupportedOperationException,
        ConstructorCase(CONSTRUCTOR_RUNNER_SENTINEL) {
                expectUnsupportedOperation {
                    throw IllegalArgumentException("Wrong exception kind sentinel.")
                }
            }
            .evaluate()
            .error is IllegalArgumentException,
    )
