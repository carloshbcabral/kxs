package kotlinxmlsigner.privatefixtures.multireference

import java.security.KeyPair
import java.security.interfaces.RSAPublicKey
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiMainCases(private val fixture: MultiFixture) {
    suspend fun run(): Unit =
        fixture.row("F11") {
            fixture.main.run {
                val isEntryMain = fixture.main.isMainThread()
                check(isEntryMain)
                val pair = fixture.keys(MULTI_RSA)
                val originalPublic = pair.public
                check(originalPublic is RSAPublicKey)
                val observer =
                    MultiPublicProbe(originalPublic) {
                        check(fixture.worker.isCurrent() && !fixture.main.isMainThread())
                    }
                val borrowed = KeyPair(observer, pair.private)
                val options =
                    XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))
                val created =
                    multiCreated(
                        fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, borrowed),
                    )
                check(fixture.main.isMainThread() && observer.modulusReads.get() > 0)
                val checked =
                    multiValid(
                        value = fixture.verify(created.xml, pair.public, multiRequirement("A", 0)),
                        count = 2,
                        index = 0,
                        id = "A",
                        text = "alpha",
                    )
                val before = fixture.worker.dispatches.get()
                check(multiPayloadText(checkNotNull(checked.payload).root) == "alpha")
                val isReadDispatched = fixture.worker.dispatches.get() > before
                val isResumedMain = fixture.main.isMainThread()
                check(isResumedMain && isReadDispatched)
                fixture.save(id = "F11", created = created, pair = pair, targets = listOf("A", "B"))
                listOf(
                    fixture.main.scope,
                    "ENTRY_MAIN=$isEntryMain",
                    "RESUMED_MAIN=$isResumedMain",
                    "PUBLIC_READS=${observer.modulusReads.get()}",
                    "PAYLOAD_READ_DISPATCHED=$isReadDispatched",
                )
            }
        }
}
