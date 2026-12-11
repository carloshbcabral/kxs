package kotlinxmlsigner.privatefixtures.multireference

import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiReuseCases(private val fixture: MultiFixture) {
    suspend fun concurrent(): Unit =
        fixture.row("F08") {
            val pair = fixture.keys(MULTI_RSA)
            val options =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
            val results = coroutineScope {
                val first = async {
                    multiCreated(
                        fixture.create(fixture.text("assets/concurrent-first.xml"), options, pair),
                    )
                }
                val second = async {
                    multiCreated(
                        fixture.create(fixture.text("assets/concurrent-second.xml"), options, pair),
                    )
                }
                listOf(first.await(), second.await())
            }
            check(results[0].xml != results[1].xml)
            for ((index, created) in results.withIndex()) {
                val text = if (index == 0) "first" else "second"
                multiValid(
                    value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                    count = 2,
                    index = 0,
                    id = "A",
                    text = text,
                )
                multiValid(
                    value = fixture.verify(created.xml, pair.public, multiRequirement("B", 1)),
                    count = 2,
                    index = 1,
                    id = "B",
                    text = "beta",
                )
                fixture.save(
                    id = "F08-${index + 1}",
                    created = created,
                    pair = pair,
                    targets = listOf("A", "B"),
                )
            }
            listOf("CONCURRENT_CREATIONS=2", "INDEPENDENT_PAYLOADS=4", "SHARED_FACADES=true")
        }

    suspend fun recovery(): Unit =
        fixture.row("F09") {
            val xml = fixture.text(MULTI_DEFAULT_ASSET)
            val key = MultiPrivateProbe()
            val duplicate =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("A")))
            multiCreationFailure(
                fixture.create(xml, duplicate, privateKey = key),
                MULTI_REFERENCE_UNSUPPORTED,
            )
            check(key.algorithmReads.get() == 0 && key.exportReads.get() == 0)
            val pair = fixture.keys(MULTI_RSA)
            val options =
                XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
            val created = multiCreated(fixture.create(xml, options, pair))
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                count = 2,
                index = 0,
                id = "A",
                text = "alpha",
            )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("B", 1)),
                count = 2,
                index = 1,
                id = "B",
                text = "beta",
            )
            fixture.save(id = "F09", created = created, pair = pair, targets = listOf("A", "B"))
            listOf(
                "FIRST=REFERENCE.UNSUPPORTED_REFERENCE",
                "REJECTED_PRIVATE_READS=${key.algorithmReads.get()}",
                "RECOVERY=MATCH,MATCH",
            )
        }
}
