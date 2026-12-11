package kotlinxmlsigner.privatefixtures.enveloping

import java.security.KeyPair

/** Shared behavioral entrypoint; the adapter supplies assets, bound keys, records and captures. */
internal object EnvelopingCases {
    suspend fun run(
        fixture: EnvelopingFixture,
        keystoreKey: (suspend () -> KeyPair)? = null,
    ): Unit {
        EnvelopingPositiveCases(fixture).run()
        EnvelopingRejectionCases(fixture).run()
        EnvelopingBudgetCases(fixture).run()
        val lifecycle = EnvelopingLifecycleCases(fixture)
        lifecycle.wrongKeys()
        lifecycle.cancelledBeforeStart()
        lifecycle.cancelledDuringKeyAccess()
        lifecycle.concurrent()
        lifecycle.keystore(keystoreKey)
    }
}
