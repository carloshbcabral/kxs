package kotlinxmlsigner.privatefixtures.detached

import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinxmlsigner.XmlSignatureAlgorithm

internal class DetachedReuseCases(private val fixture: DetachedFixture) {
    suspend fun concurrent(): Unit = coroutineScope {
        val operations =
            listOf(DETACHED_RSA_ROLE, "EC_256_02", "EC_256_03").mapIndexed { index, role ->
                async {
                    val pair = fixture.keys(role)
                    val bytes = byteArrayOf(index.toByte()) + fixture.content(DetachedBody.ALL256)
                    val uri = "urn:kxs:detached:concurrent:$index"
                    val algorithm =
                        if (role == DETACHED_RSA_ROLE) {
                            XmlSignatureAlgorithm.RSA_SHA256
                        } else {
                            XmlSignatureAlgorithm.ECDSA_SHA256
                        }
                    val created =
                        fixture.create(
                            pair = pair,
                            content = bytes,
                            referenceUri = uri,
                            algorithm = algorithm,
                        )
                    fixture
                        .verify(
                            xml = created.xml,
                            key = pair.public,
                            content = bytes,
                            identity = DetachedUriRequirement(referenceUri = uri),
                        )
                        .also { probe ->
                            detachedValid(probe = probe, content = bytes, referenceUri = uri)
                        }
                }
            }
        val probes = operations.map { it.await() }
        fixture.done(
            number = 187,
            observation = "SHARED_FACADES_CONCURRENT_RESOURCE_ISOLATION",
            operations = probes.size * OPERATIONS_PER_TUPLE,
            probes = probes,
        )
    }

    suspend fun failureThenSuccess(): Unit {
        val original = fixture.originals[DetachedBody.ALL256.ordinal]
        val wrong =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = detachedMutation(original.content),
            )
        detachedInvalid(probe = wrong, signatureIsValid = true)
        val right =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = original.content,
            )
        detachedValid(probe = right, content = original.content)
        fixture.done(
            number = 188,
            observation = "FAILURE_THEN_SUCCESS_FRESH_STATE",
            operations = 2,
            probes = listOf(wrong, right),
        )
    }

    private companion object {
        const val OPERATIONS_PER_TUPLE: Int = 2
    }
}
