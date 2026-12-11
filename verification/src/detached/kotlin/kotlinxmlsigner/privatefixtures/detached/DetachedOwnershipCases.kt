package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlDetachedSignatureOptions

internal class DetachedOwnershipCases(private val fixture: DetachedFixture) {
    private val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun run(): Unit {
        creationSnapshot()
        resolverSnapshot()
        getterCopies()
        operationIsolation()
        rawIdentity()
    }

    private suspend fun creationSnapshot(): Unit {
        val input = fixture.content(DetachedBody.ALL256)
        val expected = input.copyOf()
        val observedPublic =
            observedDetachedRsaPublic(
                pair = original.pair,
                observed = { input[0] = (expected[0].toInt() xor 1).toByte() },
            )
        val result =
            detachedCreated(
                fixture.creator.createDetached(
                    content = input,
                    privateKey = original.pair.private,
                    publicKey = observedPublic,
                    options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
                ),
            )
        check(observedPublic.modulusReads.get() > 0)
        check(!input.contentEquals(expected))
        check(result.payload.bytes.contentEquals(expected))
        val probe = fixture.verify(xml = result.xml, key = original.pair.public, content = expected)
        detachedValid(probe = probe, content = expected)
        fixture.done(
            number = 173,
            observation = "CREATION_PRE_KEY_OWNED_SNAPSHOT",
            operations = 2,
            probes = listOf(probe),
        )
    }

    private suspend fun resolverSnapshot(): Unit {
        val borrowed = original.content.copyOf()
        val probe =
            fixture.verify(xml = original.xml, key = original.pair.public, content = borrowed)
        val checked = detachedValid(probe = probe, content = original.content)
        borrowed.fill(0)
        val payload = checkNotNull(checked.payload)
        check(payload.bytes.contentEquals(original.content))
        check(
            payload.referenceUri == DETACHED_URI &&
                payload.sha256Digest.contentEquals(detachedDigest(original.content)),
        )
        fixture.done(
            number = 174,
            observation = "RESOLVER_ALIAS_AFTER_COMPLETION_ISOLATED",
            probes = listOf(probe),
        )
    }

    private suspend fun getterCopies(): Unit {
        val probe =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = original.content,
            )
        val payload = checkNotNull(detachedValid(probe = probe, content = original.content).payload)
        val first = payload.bytes
        val hash = payload.sha256Digest
        first.fill(0)
        hash.fill(0)
        check(payload.bytes.contentEquals(original.content))
        check(payload.sha256Digest.contentEquals(detachedDigest(original.content)))
        check(probe.resolver.calls.get() == 1)
        fixture.done(
            number = 175,
            observation = "PAYLOAD_AND_DIGEST_GETTERS_COPY",
            probes = listOf(probe),
        )
    }

    private suspend fun operationIsolation(): Unit {
        val first =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = original.content,
            )
        val previous =
            checkNotNull(detachedValid(probe = first, content = original.content).payload)
        val second =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = detachedMutation(original.content),
            )
        detachedInvalid(probe = second, signatureIsValid = true)
        check(previous.bytes.contentEquals(original.content))
        fixture.done(
            number = 176,
            observation = "NO_CROSS_OPERATION_RESOURCE_CACHE",
            operations = 2,
            probes = listOf(first, second),
        )
    }

    private suspend fun rawIdentity(): Unit {
        val probe =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = original.content,
            )
        val result = detachedValid(probe = probe, content = original.content)
        val payload = checkNotNull(result.payload)
        check(payload.size == DETACHED_BINARY_BYTES && payload.referenceUri == result.referenceUri)
        check(result.referenceUri == result.requiredReferenceUri)
        check(result.references.single().canonicalization == null)
        fixture.done(
            number = 177,
            observation = "RAW_RESOURCE_URI_DIGEST_SNAPSHOT_BOUND",
            probes = listOf(probe),
        )
    }
}
