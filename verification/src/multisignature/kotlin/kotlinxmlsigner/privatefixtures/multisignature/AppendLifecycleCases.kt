package kotlinxmlsigner.privatefixtures.multisignature

import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicBoolean
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class AppendLifecycleCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        realPrivateOnMain()
        descriptorOwnership()
    }

    private suspend fun realPrivateOnMain(): Unit =
        fixture.row("Q07") {
            fixture.platform.main.run {
                val isEntryMain = fixture.platform.main.isMainThread()
                check(isEntryMain)
                val original = fixture.key(APPEND_NEW_RSA)
                val public = original.public
                check(public is RSAPublicKey)
                val observer =
                    AppendPublicProbe(public) {
                        check(fixture.worker.isCurrent() && !fixture.platform.main.isMainThread())
                    }
                val request =
                    fixture.request().copy(privateKey = original.private, publicKey = observer)
                check(request.privateKey === original.private)
                val created = appendCreated(fixture.append(request))
                check(fixture.platform.main.isMainThread() && observer.modulusReads.get() > 0)
                val document = fixture.document(created, appendInput(), appendNewSigner(fixture))
                val dispatches = fixture.worker.dispatches.get()
                appendBothValid(fixture, document)
                val isPayloadReadDispatched = fixture.worker.dispatches.get() > dispatches
                val isResumedMain = fixture.platform.main.isMainThread()
                check(isResumedMain && isPayloadReadDispatched)
                fixture.save("Q07", document)
                listOf(
                    fixture.platform.main.scope,
                    "ENTRY_MAIN=$isEntryMain",
                    "RESUMED_MAIN=$isResumedMain",
                    "PUBLIC_READS=${observer.modulusReads.get()}",
                    "PAYLOAD_READ_DISPATCHED=$isPayloadReadDispatched",
                    "ORIGINAL_NATIVE_PRIVATE_HANDLE=true",
                )
            }
        }

    private suspend fun descriptorOwnership(): Unit =
        fixture.row("Q08") {
            val path = mutableListOf(0, 0)
            val location =
                XmlElementLocation(
                    elementPath = path,
                    expectedName = appendLocation("A").expectedName,
                    expectedParentName = appendLocation("A").expectedParentName,
                )
            val targets =
                mutableListOf(XmlSameDocumentReferenceTarget("#A", location), appendTarget("B"))
            val options = XmlSameDocumentSignatureOptions(targets)
            val original = fixture.key(APPEND_NEW_RSA)
            val public = original.public
            check(public is RSAPublicKey)
            val isMutated = AtomicBoolean()
            val observer =
                AppendPublicProbe(public) {
                    check(fixture.worker.isCurrent())
                    if (isMutated.compareAndSet(false, true)) {
                        targets.clear()
                        targets.add(appendTarget("B"))
                        path[0] = Int.MAX_VALUE
                    }
                }
            val request =
                fixture
                    .request()
                    .copy(options = options, publicKey = observer, privateKey = original.private)
            val created = appendCreated(fixture.append(request))
            check(isMutated.get() && observer.modulusReads.get() > 0)
            check(created.options.targets.map { it.referenceUri } == listOf("#A", "#B"))
            val firstCreatedTarget = created.options.targets.first()
            check(firstCreatedTarget.location.elementPath == listOf(0, 0))
            val document = fixture.document(created, appendInput(), appendNewSigner(fixture))
            appendBothValid(fixture, document)
            fixture.save("Q08", document)
            listOf(
                "AFTER_CAPTURE_PUBLIC_OBSERVER=true",
                "CALLER_LIST_MUTATED=true",
                "TARGET_ORDER=A,B",
                "OWNED_PATH_UNCHANGED=true",
                "ORIGINAL_NATIVE_PRIVATE_HANDLE=true",
            )
        }
}
