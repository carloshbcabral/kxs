package kotlinxmlsigner.privatefixtures.ecformat

import java.io.File
import kotlinx.coroutines.runBlocking

/** Plain host transport; never establishes Android or collector execution by itself. */
public object EcFormatMain {
    /** Writes the frozen shared matrix observations to one new report. */
    @JvmStatic
    public fun main(arguments: Array<String>): Unit {
        require(arguments.size == 1 || arguments.size == 2)
        val report = File(arguments[0])
        val interopRoot = arguments.getOrNull(1)?.let { File(it).canonicalFile }
        val reader: ((String) -> ByteArray)? = interopRoot?.let { root ->
            { name: String -> readInterop(root = root, name = name) }
        }
        check(!report.exists())
        val json = runBlocking { runEcdsaFormatProbe(interopAssets = reader) }
        report.writeText(json + "\n", Charsets.UTF_8)
        System.out.println(json)
    }
}

private fun readInterop(root: File, name: String): ByteArray {
    require(
        name.matches(
            Regex(
                """IR[0-9]{3}/(signedinfo\.c14n|public-key\.x509|signature\.xml-raw|signature\.der)""",
            ),
        ),
    )
    val file = File(root, name).canonicalFile
    check(
        file.toPath().startsWith(root.toPath()) &&
            file.isFile &&
            file.length() <= EC_MAX_RECEIPT_BYTES,
    )
    return file.readBytes().also { check(it.size <= EC_MAX_RECEIPT_BYTES) }
}

private const val EC_MAX_RECEIPT_BYTES: Long = 8192
