package kotlinxmlsigner.privatefixtures.ecengine

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.coroutines.runBlocking

/** Host collector only; the suspend probe remains reusable by an Android consumer. */
public object EngineMain {
    /** Writes one bounded host report and public creation artifacts. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.size == 2)
        val root = Path.of(arguments[1]).toAbsolutePath().normalize()
        val artifacts = Path.of(arguments[0]).toAbsolutePath().parent.resolve("generated")
        val result =
            runEcdsaEngineProbe(
                readAsset = { name ->
                    require(
                        name.matches(
                            Regex(
                                "IR[0-9]{3}/(?:signedinfo.c14n|signature.xml-raw|public-key.x509)",
                            ),
                        ),
                    )
                    val target = root.resolve(name).normalize()
                    check(target.startsWith(root))
                    Files.readAllBytes(target)
                },
                createdArtifact = { name, bytes ->
                    require(name.matches(Regex("EI[0-9]{3}/(?:document.xml|public-key.x509)")))
                    require(bytes.size <= 65_536)
                    val target = artifacts.resolve(name).normalize()
                    check(target.startsWith(artifacts) && !Files.exists(target))
                    Files.createDirectories(target.parent)
                    Files.write(target, bytes)
                },
            )
        Files.writeString(Path.of(arguments[0]), result + "\n", StandardCharsets.UTF_8)
        PairedFixtureKeys.writeUsage(
            Path.of(arguments[0]).toAbsolutePath().parent.resolve("paired-key-usage.tsv"),
        )
        System.out.write("ECDSA_ENGINE_REPORT_WRITTEN\n".toByteArray(StandardCharsets.UTF_8))
    }
}
