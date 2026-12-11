package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlSignatureLimits

private const val CANONICAL_LIMIT: String = "SIGNATURE.CANONICAL_BYTES_LIMIT"
private const val RAW_DIGEST_LIMIT: String = "SIGNATURE.RESOURCE_DIGEST_BYTES_LIMIT"

/** Canonical work and raw digest work have separate gates and rejection reasons. */
internal class DetachedCanonicalBudgetCases(private val fixture: DetachedFixture) {
    private val support = DetachedBudgetSupport(fixture)

    suspend fun run(): Unit {
        signedInfoBounds()
        creationReservations()
        verificationBounds()
    }

    private suspend fun signedInfoBounds(): Unit {
        val exact =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxSignedInfoBytes = DETACHED_SIGNED_INFO_BYTES,
                    ),
            )
        val created = support.create(exact)
        val positive = support.verify(config = exact, xml = created.xml)
        detachedValid(probe = positive, content = support.original.content)
        fixture.done(
            number = 157,
            observation = "SIGNED_INFO_BYTES_EXACT_VALID",
            operations = 2,
            probes = listOf(positive),
        )
        val short =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxSignedInfoBytes = DETACHED_SIGNED_INFO_BYTES - 1,
                    ),
            )
        val creation =
            support.rejectCreation(config = short, expected = "SIGNATURE.SIGNED_INFO_LIMIT")
        val failed = support.verify(short)
        detachedVerificationFailure(probe = failed, expected = creation, calls = 0)
        fixture.done(number = 158, observation = creation, operations = 2, probes = listOf(failed))
    }

    private suspend fun creationReservations(): Unit {
        val exact =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxCanonicalBytes = DETACHED_CANONICAL_CREATION_BYTES,
                    ),
                resource =
                    XmlDetachedResourceLimits(
                        maxResourceBytes = DETACHED_BINARY_BYTES,
                        maxDigestBytes = DETACHED_RAW_CREATION_BYTES,
                        maxResolverCalls = 0,
                    ),
            )
        support.create(exact)
        fixture.done(
            number = 159,
            observation = "CREATION_CANONICAL_1100_RAW_512_VALID_NO_RESOLVER_SLOT",
        )
        val canonical =
            support.rejectCreation(
                config =
                    DetachedBudgetConfig(
                        signature =
                            XmlSignatureLimits(
                                maxTransformsPerReference = 0,
                                maxCanonicalBytes = DETACHED_CANONICAL_CREATION_BYTES - 1,
                            ),
                        resource = exact.resource,
                    ),
                expected = CANONICAL_LIMIT,
            )
        val raw =
            support.rejectCreation(
                config =
                    DetachedBudgetConfig(
                        signature = exact.signature,
                        resource =
                            XmlDetachedResourceLimits(
                                maxDigestBytes = DETACHED_RAW_CREATION_BYTES - 1,
                            ),
                    ),
                expected = RAW_DIGEST_LIMIT,
            )
        fixture.done(
            number = 160,
            observation = "CREATION_CANONICAL_AND_RAW_RESERVATIONS_DISTINCT",
            operations = 2,
            details = listOf(canonical, raw),
        )
    }

    private suspend fun verificationBounds(): Unit {
        val exact =
            DetachedBudgetConfig(
                signature =
                    XmlSignatureLimits(
                        maxTransformsPerReference = 0,
                        maxCanonicalBytes = DETACHED_SIGNED_INFO_BYTES,
                    ),
                resource =
                    XmlDetachedResourceLimits(maxDigestBytes = DETACHED_RAW_VERIFICATION_BYTES),
            )
        val positive = support.verify(exact)
        detachedValid(probe = positive, content = support.original.content)
        fixture.done(
            number = 161,
            observation = "VERIFICATION_CANONICAL_550_RAW_256_VALID",
            probes = listOf(positive),
        )
        val canonical =
            support.verify(
                config =
                    DetachedBudgetConfig(
                        signature =
                            XmlSignatureLimits(
                                maxTransformsPerReference = 0,
                                maxCanonicalBytes = DETACHED_SIGNED_INFO_BYTES - 1,
                            ),
                        resource = exact.resource,
                    ),
            )
        detachedVerificationFailure(
            probe = canonical,
            expected = CANONICAL_LIMIT,
            calls = 0,
        )
        val raw =
            support.verify(
                config =
                    DetachedBudgetConfig(
                        signature = exact.signature,
                        resource =
                            XmlDetachedResourceLimits(
                                maxDigestBytes = DETACHED_RAW_VERIFICATION_BYTES - 1,
                            ),
                    ),
            )
        detachedVerificationFailure(
            probe = raw,
            expected = RAW_DIGEST_LIMIT,
            calls = 1,
        )
        fixture.done(
            number = 162,
            observation = "VERIFICATION_CANONICAL_AND_RAW_LIMITS_DISTINCT",
            operations = 2,
            probes = listOf(canonical, raw),
            details = listOf(CANONICAL_LIMIT, RAW_DIGEST_LIMIT),
        )
    }
}
