package kotlinxmlsigner.privatecoverage.preflightgap

import java.io.PrintStream
import java.nio.file.Path
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureVerifier

internal object FocusedPreflightProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        PreflightCli().run(args)
    }
}

private class PreflightCli(
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val output: PrintStream = System.out,
) {
    fun run(args: Array<String>) {
        require(args.size == 1)
        val rows = runBlocking {
            runFocusedPreflight(
                inputRoot = Path.of(args.single()),
                workerDispatcher = workerDispatcher,
            )
        }
        output.println(preflightJson(rows))
        check(rows.all { it.isPassed }) { "Focused preflight rejection contracts failed." }
    }
}

internal data class PreflightRow(val id: String, val isPassed: Boolean)

internal suspend fun runFocusedPreflight(
    inputRoot: Path,
    workerDispatcher: CoroutineDispatcher,
): List<PreflightRow> =
    withContext(workerDispatcher) {
        val context = currentCoroutineContext()
        context.ensureActive()
        val inputs = PreflightInputs(inputRoot)
        val key =
            KeyFactory.getInstance("RSA")
                .generatePublic(X509EncodedKeySpec(inputs.bytes("A2048.public.x509")))
        val result = ArrayList<PreflightRow>()
        for (vector in PREFLIGHT_VECTORS) {
            context.ensureActive()
            val isPassed =
                try {
                    rejectedCase(
                        inputs = inputs,
                        vector = vector,
                        key = key,
                        workerDispatcher = workerDispatcher,
                    )
                    true
                } catch (failure: CancellationException) {
                    throw failure
                } catch (_: IllegalStateException) {
                    false
                }
            result.add(PreflightRow(id = vector.id, isPassed = isPassed))
        }
        context.ensureActive()
        result.toList()
    }

private suspend fun rejectedCase(
    inputs: PreflightInputs,
    vector: PreflightVector,
    key: PublicKey,
    workerDispatcher: CoroutineDispatcher,
) {
    val requirement =
        XmlPayloadRequirement(
            location =
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName =
                        XmlExpandedName(namespaceUri = "urn:payload", localName = "Payload"),
                    expectedParentName =
                        XmlExpandedName(namespaceUri = "urn:env", localName = "Envelope"),
                ),
        )
    val policy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )
    val value =
        XmlSignatureVerifier(
                signatureLimits = XmlSignatureLimits(maxReferences = vector.maxReferences),
                workerDispatcher = workerDispatcher,
            )
            .verify(
                xml = inputs.bytes("cases/${vector.id}.xml").toString(Charsets.UTF_8),
                key = key,
                requiredPayload = requirement,
                idPolicy = policy,
            )
    check(value is XmlSignatureRejected)
    val failure = value.failure
    check(failure is XmlSignatureFailure.Signature && failure.reason == vector.expected)
}
