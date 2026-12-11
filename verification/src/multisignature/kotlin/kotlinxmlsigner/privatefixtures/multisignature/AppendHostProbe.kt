package kotlinxmlsigner.privatefixtures.multisignature

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.privatefixtures.ecengine.PairedFixtureKeys
import kotlinxmlsigner.privatefixtures.ecengine.expectedKeyUses

/** Standalone development caller; it is not a new desktop product target. */
internal object AppendHostProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == AppendTotals.HOST_ARGUMENTS)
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
        AppendHostDeclaration.save(
            root = keyRoot,
            output = output,
            keys = keys,
            declared = readAsset(assets, APPEND_PUBLIC_DECLARATION_ASSET),
        )
        validateOldKeys(assets, keys)
        execute(assets, output, keys)
        PairedFixtureKeys.writeUsage(output.resolve("paired-key-usage.tsv"))
        val summary =
            listOf(
                    "scope=HOST",
                    "sharedCases=42",
                    "passed=42",
                    "platformNotExecuted=1",
                    "creationCalls=34",
                    "verificationCalls=51",
                    "publicSignatureCalls=85",
                    "constructorChecks=0",
                    "portableCaptures=17",
                    "portableSignatures=34",
                    "portableReferences=66",
                    "releaseQualified=false",
                )
                .joinToString(separator = '\n'.toString(), postfix = '\n'.toString())
        Files.writeString(
            output.resolve("summary.txt"),
            summary,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        System.out.write(
            "MULTISIGNATURE_HOST_SHARED42_PASS_K01_ANDROID_OPAQUE_NEX\n".encodeToByteArray(),
        )
        System.out.flush()
    }

    private suspend fun execute(
        assets: Path,
        output: Path,
        keys: Map<String, KeyPair>,
        workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): Unit {
        Executors.newSingleThreadExecutor { task -> Thread(task, "append-main-surrogate") }
            .asCoroutineDispatcher()
            .use { dispatcher ->
                Files.newBufferedWriter(
                        output.resolve("observations.tsv"),
                        StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE_NEW,
                    )
                    .use { writer ->
                        val recorder = AppendHostRecorder(writer)
                        val captures =
                            AppendHostCapture(output, keys.mapValues { it.value.public.encoded })
                        val fixture =
                            AppendFixture(
                                platform =
                                    AppendPlatform(
                                        keys = { checkNotNull(keys[it]) },
                                        main = AppendHostMain(dispatcher),
                                        worker = workerDispatcher,
                                    ),
                                asset = { readAsset(assets, it) },
                                record = recorder::accept,
                                capture = captures::accept,
                            )
                        AppendCases.runShared(fixture)
                        fixture.notExecutedOpaque()
                        recorder.complete()
                        captures.complete()
                    }
            }
    }

    private fun validateOldKeys(root: Path, keys: Map<String, KeyPair>): Unit {
        for (id in listOf("A01", "A03", "A11", "A19", "A22")) {
            val input = appendInput(id)
            val expected = readAsset(root, "old/$id.public.x509")
            check(MessageDigest.isEqual(expected, checkNotNull(keys[input.oldRole]).public.encoded))
        }
    }

    private fun readAsset(root: Path, name: String): ByteArray {
        check(
            name == APPEND_PUBLIC_DECLARATION_ASSET ||
                name.matches(Regex("(?:old|goldens)/[A-Za-z0-9-]+(?:[.]xml|[.]public[.]x509)")),
        )
        val selected = root.resolve(name).normalize()
        check(selected.startsWith(root) && Files.isRegularFile(selected, LinkOption.NOFOLLOW_LINKS))
        check(Files.size(selected) in 1..AppendTotals.MAXIMUM_ASSET_BYTES)
        return Files.readAllBytes(selected)
    }
}

private class AppendHostMain(private val dispatcher: CoroutineDispatcher) : AppendMainAdapter {
    private val thread = AtomicReference<Thread?>()
    override val scope: String = "HOST_MAIN_SURROGATE"

    override suspend fun <T> run(operation: suspend () -> T): T =
        withContext(dispatcher) {
            thread.compareAndSet(null, Thread.currentThread())
            check(isMainThread())
            operation()
        }

    override fun isMainThread(): Boolean = Thread.currentThread() === thread.get()
}
