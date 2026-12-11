package kotlinxmlsigner.privatefixtures.multireference

import java.security.KeyPair
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiPositiveCases(private val fixture: MultiFixture) {
    suspend fun run(): Unit {
        for ((index, recipe) in multiRecipes().withIndex()) {
            val pair = fixture.keys(recipe.role)
            for (order in 0..1) {
                val id = "A" + (index * 2 + order + 1).toString().padStart(2, '0')
                val targets = if (order == 0) listOf("A", "B") else listOf("B", "A")
                fixture.row(id) {
                    val options =
                        XmlSameDocumentSignatureOptions(
                            targets.map(::multiTarget),
                            recipe.algorithm,
                        )
                    val created =
                        multiCreated(
                            fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, pair),
                        )
                    check(created.options === options)
                    verifyPair(created.xml, pair, targets)
                    fixture.save(id = id, created = created, pair = pair, targets = targets)
                    listOf(
                        "REFERENCES=2",
                        "METHOD=${recipe.algorithm.name}",
                        "ORDER=${targets.joinToString(",")}",
                    )
                }
            }
        }
        flatMaximum()
        singleMinimum()
    }

    private suspend fun flatMaximum(): Unit =
        fixture.row("A21") {
            val targets =
                (0..MultiTotals.MAXIMUM_TARGET_INDEX).map { "T" + it.toString().padStart(2, '0') }
            val pair = fixture.keys(MULTI_RSA)
            val created =
                multiCreated(
                    fixture.create(
                        fixture.text("assets/flat16.xml"),
                        XmlSameDocumentSignatureOptions(targets.map(::multiTarget)),
                        pair,
                    ),
                )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("T00", 0)),
                count = MultiTotals.MAXIMUM_TARGETS,
                index = 0,
                id = "T00",
                text = "v00",
            )
            multiValid(
                value =
                    fixture.verify(
                        created.xml,
                        pair.public,
                        multiRequirement("T15", MultiTotals.MAXIMUM_TARGET_INDEX),
                    ),
                count = MultiTotals.MAXIMUM_TARGETS,
                index = MultiTotals.MAXIMUM_TARGET_INDEX,
                id = "T15",
                text = "v15",
            )
            fixture.save(id = "A21", created = created, pair = pair, targets = targets)
            listOf("REFERENCES=16", "FIRST_LAST=MATCH")
        }

    private suspend fun singleMinimum(): Unit =
        fixture.row("A22") {
            val pair = fixture.keys(MULTI_RSA)
            val created =
                multiCreated(
                    fixture.create(
                        fixture.text(MULTI_DEFAULT_ASSET),
                        XmlSameDocumentSignatureOptions(listOf(multiTarget("A"))),
                        pair,
                    ),
                )
            multiValid(
                value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                count = 1,
                index = 0,
                id = "A",
                text = "alpha",
            )
            fixture.save(id = "A22", created = created, pair = pair, targets = listOf("A"))
            listOf("REFERENCES=1", "A=MATCH")
        }

    private suspend fun verifyPair(xml: String, pair: KeyPair, targets: List<String>): Unit {
        multiValid(
            value = fixture.verify(xml, pair.public, multiRequirement("A", targets.indexOf("A"))),
            count = 2,
            index = targets.indexOf("A"),
            id = "A",
            text = "alpha",
        )
        multiValid(
            value = fixture.verify(xml, pair.public, multiRequirement("B", targets.indexOf("B"))),
            count = 2,
            index = targets.indexOf("B"),
            id = "B",
            text = "beta",
        )
    }
}
