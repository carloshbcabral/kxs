package kotlinxmlsigner.ecengineandroid

import android.os.Looper
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.creationandroid.KeystoreFixtureMainDispatcher
import kotlinxmlsigner.creationandroid.KeystoreFixtureWorkerCounter
import kotlinxmlsigner.privatefixtures.ecengine.SOURCE
import kotlinxmlsigner.privatefixtures.ecengine.checkedXml
import kotlinxmlsigner.privatefixtures.ecengine.requireValid
import kotlinxmlsigner.privatefixtures.ecengine.requirement

/** Main-thread entry and shared-facade checks use real borrowed Android Keystore handles. */
internal class AndroidKeystoreLifecycle(
    private val key: AndroidEcKey,
    private val record: (String) -> Unit,
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val options =
        XmlEnvelopedSignatureOptions(signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256)

    suspend fun mainDefault(): Unit =
        withContext(KeystoreFixtureMainDispatcher()) {
            check(isMain())
            createAndVerify(XmlSignatureCreator(), XmlSignatureVerifier())
            check(isMain())
            record("MAIN_ENTRY_AND_RESUMPTION_DEFAULT_WORKER")
        }

    suspend fun mainObserved(): Unit =
        withContext(KeystoreFixtureMainDispatcher()) {
            check(isMain())
            val worker = KeystoreFixtureWorkerCounter(workerDispatcher)
            val creator = XmlSignatureCreator(workerDispatcher = worker)
            val verifier = XmlSignatureVerifier(workerDispatcher = worker)
            val before = worker.executions.get()
            val xml =
                checkedXml(
                    creator.createEnveloped(
                        xml = SOURCE,
                        privateKey = key.pair.private,
                        publicKey = key.pair.public,
                        options = options,
                    ),
                )
            val afterCreation = worker.executions.get()
            check(afterCreation > before)
            requireValid(verifier.verify(xml, key.pair.public, requirement()))
            check(worker.executions.get() > afterCreation && isMain())
            record("EACH_PUBLIC_CALL_DISPATCHED_NON_MAIN")
        }

    suspend fun cancelled(): Unit = coroutineScope {
        var isReturned = false
        val operation = launch {
            cancel()
            XmlSignatureCreator()
                .createEnveloped(
                    xml = SOURCE,
                    privateKey = key.pair.private,
                    publicKey = key.pair.public,
                    options = options,
                )
            isReturned = true
        }
        operation.join()
        check(operation.isCancelled && !isReturned)
        record("CANCEL_BEFORE_PUBLIC_ENTRY_NO_XML")
    }

    suspend fun concurrent(): Unit = coroutineScope {
        val creator = XmlSignatureCreator()
        val verifier = XmlSignatureVerifier()
        val operations =
            (1..CONCURRENT_OPERATIONS).map { async { createAndVerify(creator, verifier) } }
        operations.forEach { it.await() }
        record("THREE_CONCURRENT_CALLS_SHARED_FACADES_AND_BORROWED_HANDLE")
    }

    suspend fun payloadMutation(): Unit {
        val xml =
            checkedXml(
                XmlSignatureCreator()
                    .createEnveloped(
                        xml = SOURCE,
                        privateKey = key.pair.private,
                        publicKey = key.pair.public,
                        options = options,
                    ),
            )
        val changed = xml.replace(oldValue = "signed value", newValue = "changed value")
        check(changed != xml)
        val result = XmlSignatureVerifier().verify(changed, key.pair.public, requirement())
        check(result is XmlSignatureChecked && result.signature == XmlSignatureCheckState.VALID)
        check(result.integrity == XmlSignatureCheckState.INVALID && result.payload == null)
        check(result.references.single().state == XmlSignatureCheckState.INVALID)
        record("PAYLOAD_MUTATION_INVALID_REFERENCE_NO_PROTECTED_PAYLOAD")
    }

    private suspend fun createAndVerify(
        creator: XmlSignatureCreator,
        verifier: XmlSignatureVerifier,
    ): Unit {
        val xml =
            checkedXml(
                creator.createEnveloped(
                    xml = SOURCE,
                    privateKey = key.pair.private,
                    publicKey = key.pair.public,
                    options = options,
                ),
            )
        requireValid(verifier.verify(xml, key.pair.public, requirement()))
    }
}

private fun isMain(): Boolean = Looper.myLooper() == Looper.getMainLooper()

private const val CONCURRENT_OPERATIONS: Int = 3
