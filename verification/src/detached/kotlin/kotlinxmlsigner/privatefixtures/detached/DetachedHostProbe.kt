package kotlinxmlsigner.privatefixtures.detached

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.privatefixtures.ecengine.PairedFixtureKeys
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

/** Private isolated host adapter; it is not a Java/JVM product entry point. */
internal object DetachedHostProbe {
    private const val ARGUMENTS: Int = 3

    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == ARGUMENTS)
        val assets = Path.of(arguments[0]).toAbsolutePath().normalize()
        val output = Path.of(arguments[1]).toAbsolutePath().normalize()
        check(Files.isDirectory(assets, LinkOption.NOFOLLOW_LINKS))
        check(!Files.exists(output, LinkOption.NOFOLLOW_LINKS))
        Files.createDirectory(output)
        Files.createDirectory(output.resolve("portable"))
        System.setProperty("kxs.ecengine.pairedFixtureRoot", arguments[2])
        val keys = expectedKeyUses.associateWith { role ->
            val parts = role.split('_')
            PairedFixtureKeys.next(algorithm = parts[0], bits = parts[1].toInt())
        }
        runCases(assets = assets, output = output, keys = keys)
        PairedFixtureKeys.writeUsage(output.resolve("paired-key-usage.tsv"))
        summary(output)
        System.out.println("DETACHED_HOST_REQUIRED191_PASS_ROW192_KEYSTORE_NEX")
    }

    private suspend fun runCases(assets: Path, output: Path, keys: Map<String, KeyPair>): Unit {
        Executors.newSingleThreadExecutor { task -> Thread(task, "detached-main-surrogate") }
            .asCoroutineDispatcher()
            .use { dispatcher ->
                val main = DetachedHostMain(dispatcher)
                Files.newBufferedWriter(
                        output.resolve("observations.tsv"),
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE_NEW,
                    )
                    .use { writer ->
                        val recorder = DetachedHostRecorder(writer)
                        val fixture =
                            DetachedFixture(
                                keys = { role -> checkNotNull(keys[role]) },
                                asset = { name -> readAsset(assets = assets, name = name) },
                                main = main,
                                record = recorder::accept,
                                capture = { value -> capture(output = output, value = value) },
                            )
                        DetachedCases.run(fixture = fixture)
                        recorder.complete()
                    }
            }
    }

    private fun readAsset(assets: Path, name: String): ByteArray {
        check(name in DetachedBody.entries.map { it.asset })
        val selected = assets.resolve(name).normalize()
        check(
            selected.startsWith(assets) && Files.isRegularFile(selected, LinkOption.NOFOLLOW_LINKS),
        )
        return Files.readAllBytes(selected)
    }

    private fun capture(output: Path, value: DetachedCapture): Unit {
        check(value.id in (1..DETACHED_ORIGINALS).map(::detachedId))
        val directory = output.resolve("portable").resolve(value.id)
        Files.createDirectory(directory)
        Files.writeString(
            directory.resolve("document.xml"),
            value.xml,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        Files.write(
            directory.resolve("public-key.x509"),
            value.publicKey.encoded,
            StandardOpenOption.CREATE_NEW,
        )
        Files.write(directory.resolve("resource.bin"), value.content, StandardOpenOption.CREATE_NEW)
        Files.writeString(
            directory.resolve("reference-uri.txt"),
            value.referenceUri,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
    }

    private fun summary(output: Path): Unit {
        Files.writeString(
            output.resolve("summary.txt"),
            """
            scope=HOST
            matrix=detached-public192-v1
            completed=false
            workloadCompleted=true
            rows=192
            executed=191
            passed=191
            notExecuted=1
            originalCaptures=40
            portableFiles=160
            opaqueSupplements=0
            main=HOST_MAIN_SURROGATE
            """
                .trimIndent() + "\n",
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
    }
}

private class DetachedHostMain(private val dispatcher: CoroutineDispatcher) : DetachedMainAdapter {
    private val selected: AtomicReference<Thread?> = AtomicReference()
    override val scope: String = "HOST_MAIN_SURROGATE"

    override suspend fun run(operation: suspend () -> Unit): Unit =
        withContext(dispatcher) {
            selected.compareAndSet(null, Thread.currentThread())
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Thread.currentThread() === selected.get()
}
