package kotlinxmlsigner.privatefixtures.detached

import java.security.KeyPair
import java.security.Security
import java.security.interfaces.RSAPublicKey

/** The identical product matrix is called by host and Android adapters. */
internal object DetachedCases {
    private const val RSA_BITS: Int = 2048

    suspend fun run(fixture: DetachedFixture, keystore: (suspend () -> KeyPair)? = null): Unit {
        val providers = Security.getProviders().toList()
        DetachedPositiveCases(fixture).run()
        DetachedUriProfileCases(fixture).run()
        DetachedUriResourceCases(fixture).run()
        DetachedUriIdentityCases(fixture).run()
        DetachedResourceBudgetCases(fixture).run()
        DetachedCanonicalBudgetCases(fixture).run()
        DetachedSerializationBudgetCases(fixture).run()
        DetachedOwnershipCases(fixture).run()
        val keys = DetachedKeyCases(fixture)
        keys.wrongCreationKeys()
        DetachedCancellationCases(fixture).run()
        val reuse = DetachedReuseCases(fixture)
        reuse.concurrent()
        reuse.failureThenSuccess()
        keys.wrongVerificationKey()
        DetachedMainCases(fixture).run()
        opaqueKey(fixture = fixture, selected = keystore)
        val after = Security.getProviders().toList()
        check(providers.size == after.size && providers.indices.all { providers[it] === after[it] })
    }

    private suspend fun opaqueKey(
        fixture: DetachedFixture,
        selected: (suspend () -> KeyPair)?,
    ): Unit {
        if (selected == null) {
            fixture.done(
                number = DETACHED_CASES,
                observation = "NEX_ANDROID_KEYSTORE",
                operations = 0,
            )
            return
        }
        val pair = selected()
        check(pair.private.encoded == null)
        val publicKey = pair.public
        check(publicKey is RSAPublicKey && publicKey.modulus.bitLength() == RSA_BITS)
        val content = fixture.content(DetachedBody.ALL256)
        val created = fixture.create(pair = pair, content = content)
        val probe = fixture.verify(xml = created.xml, key = pair.public, content = content)
        detachedValid(probe = probe, content = content)
        fixture.capture(
            DetachedCapture(
                id = detachedId(DETACHED_CASES),
                xml = created.xml,
                publicKey = pair.public,
                referenceUri = DETACHED_URI,
                content = content.copyOf(),
            ),
        )
        fixture.done(
            number = DETACHED_CASES,
            observation = "ANDROID_KEYSTORE_DETACHED_VALID",
            operations = 2,
            probes = listOf(probe),
        )
    }
}
