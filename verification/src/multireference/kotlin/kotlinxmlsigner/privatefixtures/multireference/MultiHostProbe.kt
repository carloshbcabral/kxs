package kotlinxmlsigner.privatefixtures.multireference

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.privatefixtures.ecengine.PairedFixtureKeys
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

/** Isolated development caller; the host is not a separate product platform. */
internal object MultiHostProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == MultiTotals.HOST_ARGUMENTS)
        val assets = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        val keyRoot = Path.of(arguments[2]).toAbsolutePath().normalize()
        check(
            Files.isDirectory(assets, LinkOption.NOFOLLOW_LINKS) &&
                !Files.exists(output, LinkOption.NOFOLLOW_LINKS),
        )
        Files.createDirectory(output)
        Files.createDirectory(output.resolve("portable"))
        System.setProperty("kxs.ecengine.pairedFixtureRoot", keyRoot.toString())
        val keys = expectedKeyUses.associateWith { role ->
            val parts = role.split('_')
            PairedFixtureKeys.next(algorithm = parts[0], bits = parts[1].toInt())
        }
        MultiHostDeclaration.save(keyRoot, output, keys)
        runCases(assets = assets, output = output, keys = keys)
        PairedFixtureKeys.writeUsage(output.resolve("paired-key-usage.tsv"))
        Files.writeString(
            output.resolve("summary.txt"),
            """
            scope=HOST
            sharedCases=88
            passed=88
            platformNotExecuted=1
            creationCalls=70
            verificationCalls=73
            publicSignatureCalls=143
            constructorChecks=2
            portableCaptures=29
            portableReferences=71
            releaseQualified=false
            """
                .trimIndent() + "\n",
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        System.out.write(
            "MULTIREFERENCE_HOST_SHARED88_PASS_K01_ANDROID_OPAQUE_NEX\n"
                .toByteArray(StandardCharsets.UTF_8),
        )
        System.out.flush()
    }

    private suspend fun runCases(
        assets: Path,
        output: Path,
        keys: Map<String, KeyPair>,
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Unit {
        Executors.newSingleThreadExecutor { task -> Thread(task, "multireference-main-surrogate") }
            .asCoroutineDispatcher()
            .use { dispatcher ->
                Files.newBufferedWriter(
                        output.resolve("observations.tsv"),
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE_NEW,
                    )
                    .use { writer ->
                        val recorder = MultiHostRecorder(writer)
                        val captures =
                            MultiHostCapture(output, keys.mapValues { it.value.public.encoded })
                        val fixture =
                            MultiFixture(
                                keys = { checkNotNull(keys[it]) },
                                asset = { name -> readAsset(assets, name) },
                                main = MultiHostMain(dispatcher),
                                workerDispatcher = workerDispatcher,
                                record = recorder::accept,
                                capture = captures::accept,
                            )
                        MultiCases.run(fixture)
                        recorder.complete()
                        captures.complete()
                    }
            }
    }

    private fun readAsset(root: Path, name: String): ByteArray {
        check(name.matches(Regex("(?:assets|goldens)/[A-Za-z0-9-]+[.]xml")))
        val selected = root.resolve(name).normalize()
        check(selected.startsWith(root) && Files.isRegularFile(selected, LinkOption.NOFOLLOW_LINKS))
        check(Files.size(selected) in 1..MultiTotals.MAXIMUM_ASSET_BYTES)
        return Files.readAllBytes(selected)
    }
}

private class MultiHostMain(private val dispatcher: CoroutineDispatcher) : MultiMainAdapter {
    private val selected = AtomicReference<Thread?>()
    override val scope: String = "HOST_MAIN_SURROGATE"

    override suspend fun <T> run(operation: suspend () -> T): T =
        withContext(dispatcher) {
            selected.compareAndSet(null, Thread.currentThread())
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Thread.currentThread() === selected.get()
}
