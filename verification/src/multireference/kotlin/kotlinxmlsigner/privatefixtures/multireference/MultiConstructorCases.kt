package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiConstructorCases(private val fixture: MultiFixture) {
    suspend fun run(): Unit {
        fixture.row("D01") {
            val targets =
                (0..MultiTotals.OVER_LIMIT_TARGET_INDEX).map {
                    multiTarget("T" + it.toString().padStart(2, '0'))
                }
            fixture.assertConstructorRejected { XmlSameDocumentSignatureOptions(targets = targets) }
            listOf("IllegalArgumentException", "SIGNATURE_CALLS=0")
        }
        fixture.row("D02") {
            fixture.assertConstructorRejected {
                XmlSameDocumentSignatureOptions(
                    targets = listOf(multiTarget("A")),
                    maximumTargets = -1,
                )
            }
            listOf("IllegalArgumentException", "SIGNATURE_CALLS=0")
        }
    }
}
