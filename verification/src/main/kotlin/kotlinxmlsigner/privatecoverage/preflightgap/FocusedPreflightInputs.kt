package kotlinxmlsigner.privatecoverage.preflightgap

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

private const val INPUT_CAP = 8_388_608

/** Exact public TEST fixture bytes, checked before any case is credited. */
internal class PreflightInputs(root: Path) {
    private val values: Map<String, ByteArray>

    init {
        val normalized = root.toAbsolutePath().normalize()
        values = EXPECTED.mapValues { (relative, expected) ->
            val path = normalized.resolve(relative).normalize()
            check(
                path.startsWith(normalized) &&
                    Files.isRegularFile(path) &&
                    Files.size(path) <= INPUT_CAP.toLong(),
            )
            val bytes = Files.readAllBytes(path)
            check(bytes.size <= INPUT_CAP)
            val hash =
                MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(separator = "") {
                    byte ->
                    byte.toUByte().toString(radix = 16).padStart(length = 2, padChar = '0')
                }
            check(hash == expected)
            bytes
        }
    }

    fun bytes(relative: String): ByteArray = checkNotNull(values[relative]).copyOf()

    private companion object {
        val EXPECTED: Map<String, String> =
            mapOf(
                "A2048.public.x509" to
                    "2128ab72a6cbbc2de09828bf307dea9d657b55b56bfbd77f80a637b094d01ff4",
                "cases/NG001.xml" to
                    "c00689f3751c422972be5b89fb509453ed1da5ccb5c2870d472274a268e407d3",
                "cases/NG002.xml" to
                    "e735c06aa7a0dceb03aabca9908a404aecd939a5aef0b4422bb6356f54868712",
                "cases/NG003.xml" to
                    "245b13099b393e7553f44be7c7a3fc8cd1cb4dd736d7b18f04d1096ab42dba75",
                "cases/NG004.xml" to
                    "80f4571b2549ef89e34a26f2b43406bd5c8456b9d9eb63fbd76b92ad4c79f0f9",
                "cases/NG005.xml" to
                    "af06144226bee8a18b7c9e03be9348024e7368736c56227cafa71fbe8281995d",
                "cases/NG006.xml" to
                    "ef43bf51e3f6ebba57c52d5b89fd96afebcc802dfbb75ce0499e4c452f64d02f",
                "cases/NG007.xml" to
                    "5033c6ea95a764873dd99eb8ef1f3bdffa34a2f5935f5e058ba20ccb5ae8be04",
                "cases/NG008.xml" to
                    "94a63d4f80d661c53aed0d350bb9ed08afa4474a3e5aac7dce52307267b52ac3",
                "cases/NG009.xml" to
                    "6cb2cb44e41cad5a419fed59d2d0a98190e7663f34efc0b08ddfe80a93d07ef0",
            )
    }
}
