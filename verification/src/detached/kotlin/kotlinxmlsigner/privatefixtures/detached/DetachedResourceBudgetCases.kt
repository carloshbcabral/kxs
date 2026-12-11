package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits

private const val RESOURCE_STORAGE_LIMIT: String = "SIGNATURE.RESOURCE_BYTES_LIMIT"

internal class DetachedResourceBudgetCases(private val fixture: DetachedFixture) {
    private val support = DetachedBudgetSupport(fixture)

    suspend fun run(): Unit {
        byteBounds()
        uriBounds()
        zeroBounds()
    }

    private suspend fun byteBounds(): Unit {
        val exact =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxReferenceBytes = DETACHED_BINARY_BYTES,
                    ),
                resource = XmlDetachedResourceLimits(maxResourceBytes = DETACHED_BINARY_BYTES),
            )
        val positive = support.verify(exact)
        detachedValid(probe = positive, content = support.original.content)
        fixture.done(
            number = 153,
            observation = "RESOURCE_AND_REFERENCE_BYTES_EXACT_VALID",
            probes = listOf(positive),
        )
        val configs =
            listOf(
                DetachedBudgetConfig(
                    signature = exact.signature,
                    resource =
                        XmlDetachedResourceLimits(maxResourceBytes = DETACHED_BINARY_BYTES - 1),
                ) to RESOURCE_STORAGE_LIMIT,
                DetachedBudgetConfig(
                    signature =
                        XmlSignatureLimits(
                            maxTransformsPerReference = 0,
                            maxReferenceBytes = DETACHED_BINARY_BYTES - 1,
                        ),
                    resource = exact.resource,
                ) to "SIGNATURE.REFERENCE_BYTES_LIMIT",
            )
        val probes = configs.map { item ->
            support.verify(item.first).also { probe ->
                detachedVerificationFailure(probe = probe, expected = item.second, calls = 1)
            }
        }
        fixture.done(
            number = 154,
            observation = "RESOURCE_AND_REFERENCE_LIMITS_DISTINCT",
            operations = probes.size,
            probes = probes,
            details = configs.map { it.second },
        )
    }

    private suspend fun uriBounds(): Unit {
        val exact =
            DetachedBudgetConfig(
                reference = XmlSignatureReferenceLimits(maxUriUtf8Bytes = URI_BYTES),
                uri = ENCODED_URI,
            )
        val created = support.create(exact)
        val positive = support.verify(config = exact, xml = created.xml)
        detachedValid(
            probe = positive,
            content = support.original.content,
            referenceUri = ENCODED_URI,
        )
        fixture.done(
            number = 155,
            observation = "URI_UTF8_BYTES_EXACT_VALID",
            operations = 2,
            probes = listOf(positive),
        )
        val short =
            DetachedBudgetConfig(
                reference = XmlSignatureReferenceLimits(maxUriUtf8Bytes = URI_BYTES - 1),
                uri = ENCODED_URI,
            )
        val creation =
            support.rejectCreation(config = short, expected = "REFERENCE.REFERENCE_LIMIT")
        val failed = support.verify(config = short, xml = created.xml)
        detachedVerificationFailure(probe = failed, expected = creation, calls = 0)
        fixture.done(number = 156, observation = creation, operations = 2, probes = listOf(failed))
    }

    private suspend fun zeroBounds(): Unit {
        val empty = fixture.originals[DetachedBody.EMPTY.ordinal]
        val zero =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(maxTransformsPerReference = 0, maxReferenceBytes = 0),
                resource = XmlDetachedResourceLimits(maxResourceBytes = 0, maxDigestBytes = 0L),
            )
        val valid = support.verify(config = zero, xml = empty.xml, content = empty.content)
        detachedValid(probe = valid, content = empty.content)
        fixture.done(
            number = 169,
            observation = "PRESENT_EMPTY_WITH_ZERO_BYTE_CAPS_VALID",
            probes = listOf(valid),
        )
        zeroRejections(empty)
    }

    private suspend fun zeroRejections(empty: DetachedOriginal): Unit {
        val nonempty =
            support.verify(
                config =
                    DetachedBudgetConfig(
                        resource = XmlDetachedResourceLimits(maxResourceBytes = 0),
                    ),
            )
        detachedVerificationFailure(
            probe = nonempty,
            expected = RESOURCE_STORAGE_LIMIT,
            calls = 1,
        )
        val noSlot =
            support.verify(
                config =
                    DetachedBudgetConfig(
                        resource =
                            XmlDetachedResourceLimits(
                                maxResourceBytes = 0,
                                maxDigestBytes = 0L,
                                maxResolverCalls = 0,
                            ),
                    ),
                xml = empty.xml,
                content = empty.content,
            )
        detachedVerificationFailure(
            probe = noSlot,
            expected = "SIGNATURE.RESOURCE_RESOLVER_CALL_LIMIT",
            calls = 0,
        )
        fixture.done(
            number = 170,
            observation = "ZERO_LIMITS_AND_NEGATIVE_RESOURCE_CONSTRUCTORS_REJECTED",
            operations = 2,
            probes = listOf(nonempty, noSlot),
            details =
                listOf(
                    "ZERO_STORAGE_NONEMPTY=$RESOURCE_STORAGE_LIMIT",
                    "ZERO_RESOLVER_SLOT=SIGNATURE.RESOURCE_RESOLVER_CALL_LIMIT",
                ) + negativeConstructors(),
        )
    }

    private fun negativeConstructors(): List<String> {
        rejectConstructor { XmlDetachedResourceLimits(maxResourceBytes = -1) }
        rejectConstructor { XmlDetachedResourceLimits(maxDigestBytes = -1L) }
        rejectConstructor { XmlDetachedResourceLimits(maxResolverCalls = -1) }
        return listOf(
            "NEGATIVE_RESOURCE_STORAGE=IllegalArgumentException",
            "NEGATIVE_RESOURCE_DIGEST_WORK=IllegalArgumentException",
            "NEGATIVE_RESOURCE_RESOLVER_CALLS=IllegalArgumentException",
        )
    }

    private inline fun rejectConstructor(factory: () -> XmlDetachedResourceLimits) {
        var isRejected = false
        try {
            factory()
        } catch (_: IllegalArgumentException) {
            isRejected = true
        }
        check(isRejected) { "A negative public resource limit must reject construction." }
    }

    private companion object {
        const val URI_BYTES: Int = 17
        const val ENCODED_URI: String = "urn:kxs:caf%C3%A9"
    }
}
