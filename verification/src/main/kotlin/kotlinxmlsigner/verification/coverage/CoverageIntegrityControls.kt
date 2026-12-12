package kotlinxmlsigner.verification.coverage

import com.intellij.rt.coverage.util.ProjectDataLoader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

private const val FOUNDATION_ROOT = "runtimeFoundationRoot"

private class ControlRun(
    val core: File,
    val vendor: File,
    val coreReceipt: File,
    val vendorReceipt: File,
    val work: File,
) {
    val controls: MutableList<String> = mutableListOf()
    val record: Map<String, String> = coverageRecord(coreReceipt, "coverage-receipt-v1")
    val identity: CoverageIdentity = CoverageIdentity(core)

    fun reject(name: String, operation: () -> Unit) {
        expectRejected(operation)
        controls.add(name)
    }
}

private fun expectRejected(operation: () -> Unit) {
    try {
        operation()
    } catch (_: IllegalStateException) {
        return
    }
    error("Coverage integrity control did not reject.")
}

/**
 * Negative controls retain the deliberately corrupt case's expected native diagnostic separately.
 */
internal object CoverageIntegrityControls {
    private const val ARGUMENT_COUNT: Int = 5
    private const val WORK_ARGUMENT: Int = 4
    private const val VENDOR_RECEIPT_ARGUMENT: Int = 3
    private const val CONTROL_COUNT: Int = 16

    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.size == ARGUMENT_COUNT) {
            "Expected core/vendor identities, core/vendor receipts and an output directory."
        }
        val run =
            ControlRun(
                core = File(arguments[0]),
                vendor = File(arguments[1]),
                coreReceipt = File(arguments[2]),
                vendorReceipt = File(arguments[VENDOR_RECEIPT_ARGUMENT]),
                work = File(arguments[WORK_ARGUMENT]),
            )
        run.work.mkdirs()
        validate(run.core, listOf(run.coreReceipt))
        validate(run.vendor, listOf(run.vendorReceipt))
        identityControls(run)
        receiptControls(run)
        corruptNativeControl(run)
        sourceAndClassControls(run)
        vendorPayloadControl(run)
        xmlControls(run)
        check(run.controls.size == CONTROL_COUNT && run.controls.distinct().size == CONTROL_COUNT)
        System.out.println(
            """{"completed":true,"matrix":"coverage-integrity-v2","total":${run.controls.size},"allPassed":true,"expectedNativeDiagnostics":1}""",
        )
        File(run.work, "controls.txt").writeText(run.controls.joinToString("\n", postfix = "\n"))
    }

    private fun identityControls(run: ControlRun) {
        run.reject("missing-identity") { CoverageIdentity(File(run.work, "missing.identity")) }
        run.reject("wrong-owned-module-scope") {
            val alternate = if (run.identity.kind == "core") "evidence" else "core"
            val changed = run.identity.fields + ("kind" to alternate)
            CoverageIdentity(writeRecord(run.work, "wrong-module.identity", changed))
        }
        run.reject("duplicate-identity-key") {
            val target = File(run.work, "duplicate.identity")
            target.writeText(run.core.readText() + "kind=core\n")
            CoverageIdentity(target)
        }
        run.reject("duplicate-receipt") {
            validate(run.core, listOf(run.coreReceipt, run.coreReceipt))
        }
        run.reject("wrong-identity-binding") {
            val changed = run.record + ("identity" to "invalid")
            validate(run.core, listOf(writeRecord(run.work, "wrong-binding.receipt", changed)))
        }
    }

    private fun receiptControls(run: ControlRun) {
        run.reject("empty-data") { changedData(run, "empty", byteArrayOf()) }
        run.reject("wrong-data-hash") {
            val changed = run.record + ("dataSha256" to "invalid")
            validate(run.core, listOf(writeRecord(run.work, "wrong-hash.receipt", changed)))
        }
        run.reject("missing-data") {
            val changed = run.record + ("data" to File(run.work, "missing.ic").path)
            validate(run.core, listOf(writeRecord(run.work, "missing-data.receipt", changed)))
        }
        run.reject("warning-with-native-success") {
            val log =
                File(run.work, "warning.log").apply {
                    writeText("WARNING: synthetic coverage warning\n")
                }
            val changed = run.record + mapOf("log" to log.path, "logSha256" to coverageHash(log))
            validate(run.core, listOf(writeRecord(run.work, "warning.receipt", changed)))
        }
    }

    private fun corruptNativeControl(run: ControlRun) {
        val originalOut = System.out
        val originalErr = System.err
        val captured = ByteArrayOutputStream()
        val isRejected =
            PrintStream(captured, true, Charsets.UTF_8).use { stream ->
                try {
                    System.setOut(stream)
                    System.setErr(stream)
                    changedData(run, "corrupt", "corrupt".toByteArray(Charsets.US_ASCII))
                    false
                } catch (failure: IllegalStateException) {
                    check(failure.message == "Native coverage data/report warning.")
                    true
                } finally {
                    System.setOut(originalOut)
                    System.setErr(originalErr)
                }
            }
        File(run.work, "corrupt-data-expected-warning.log").writeBytes(captured.toByteArray())
        check(isRejected && coverageWarning.containsMatchIn(captured.toString(Charsets.UTF_8))) {
            "The deliberately corrupt input must emit a native warning and be rejected."
        }
        run.controls.add("corrupt-native-data")
    }

    private fun sourceAndClassControls(run: ControlRun) {
        for ((prefix, extension) in listOf("class" to "class", "source" to "kt")) {
            val keys =
                if (prefix == "source") {
                    listOf("sourceRoot", "runtimeSourceRoot", FOUNDATION_ROOT).filter {
                        it in run.identity.fields
                    }
                } else {
                    listOf("classRoot")
                }
            for (key in keys) {
                val original = File(run.identity.fields.getValue(key))
                val changedRoot = File(run.work, "$key-changed")
                check(original.copyRecursively(changedRoot, overwrite = true))
                val target =
                    changedRoot.walkTopDown().first { it.isFile && it.extension == extension }
                val bytes = target.readBytes()
                bytes[0] = (bytes[0].toInt() xor 1).toByte()
                target.writeBytes(bytes)
                val changed = run.identity.fields + (key to changedRoot.path)
                expectRejected {
                    CoverageIdentity(writeRecord(run.work, "$key-changed.identity", changed))
                }
            }
            run.controls.add("wrong-$prefix-bytes")
        }
    }

    private fun xmlControls(run: ControlRun) {
        run.reject("missing-xml") { CoverageXml(File(run.work, "missing.xml")) }
        run.reject("duplicate-native-counter") {
            val xml =
                File(run.work, "duplicate.xml").apply {
                    writeText(
                        """<report><counter type="LINE" covered="1" missed="0"/><counter type="LINE" covered="1" missed="0"/></report>""",
                    )
                }
            CoverageXml(xml).counter("LINE")
        }
        run.reject("empty-native-counter") {
            val xml =
                File(run.work, "empty.xml").apply {
                    writeText("""<report><counter type="LINE" covered="0" missed="0"/></report>""")
                }
            check(CoverageXml(xml).counter("LINE").total > 0)
        }
    }

    private fun vendorPayloadControl(run: ControlRun) {
        val identity = CoverageIdentity(run.vendor)
        val original = File(identity.fields.getValue("vendorJar"))
        val changedJar = File(run.work, "vendor-wrong-payload.jar")
        mutateVendorPayload(original, changedJar, identity.classHashes.keys.sorted().first())
        val changed =
            identity.fields +
                mapOf(
                    "vendorJar" to changedJar.path,
                    "vendorJarSha256" to coverageHash(changedJar),
                )
        var isPayloadRejected = false
        try {
            CoverageIdentity(writeRecord(run.work, "vendor-wrong-payload.identity", changed))
        } catch (failure: IllegalStateException) {
            check(failure.message == VENDOR_PAYLOAD_REJECTION)
            isPayloadRejected = true
        }
        check(isPayloadRejected) {
            "Changed payload with a correct new global JAR hash was accepted."
        }
        run.controls.add("wrong-vendor-class-payload")
    }

    private fun changedData(run: ControlRun, name: String, bytes: ByteArray) {
        val data = File(run.work, "$name.ic").apply { writeBytes(bytes) }
        val changed = run.record + mapOf("data" to data.path, "dataSha256" to coverageHash(data))
        validate(run.core, listOf(writeRecord(run.work, "$name.receipt", changed)))
    }

    private fun validate(manifest: File, receipts: List<File>) {
        val identity = CoverageIdentity(manifest)
        for (binary in identity.verifyReceipts(receipts)) {
            check(checkedCoverageEngine { ProjectDataLoader.load(binary) }.classes.isNotEmpty()) {
                "Native coverage data contains no classes."
            }
        }
    }
}

/** Exercise source identity checks without collecting or accepting any execution receipts. */
internal object CoverageSourceCheck {
    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.size == 2) { "Expected core identity and control directory." }
        val identity = CoverageIdentity(File(arguments.first()))
        check(identity.kind == "core") { "Expected core coverage identity." }
        val work = File(arguments.last())
        val fields = identity.fields
        val missing = fields - FOUNDATION_ROOT
        val duplicate = fields + (FOUNDATION_ROOT to identity.sourceRoot.path)
        expectRejected { CoverageIdentity(writeRecord(work, "missing.identity", missing)) }
        expectRejected { CoverageIdentity(writeRecord(work, "duplicate.identity", duplicate)) }
    }
}

private fun writeRecord(work: File, name: String, fields: Map<String, String>): File =
    File(work, name).apply {
        writeText(
            fields.toSortedMap().entries.joinToString("\n", postfix = "\n") {
                "${it.key}=${it.value}"
            },
        )
    }

private fun mutateVendorPayload(original: File, changed: File, className: String) {
    ZipFile(original).use { archive ->
        changed.outputStream().use { stream ->
            ZipOutputStream(stream).use { output ->
                for (entry in archive.entries().asSequence()) {
                    writeMutatedEntry(
                        archive = archive,
                        output = output,
                        entry = entry,
                        className = className,
                    )
                }
            }
        }
    }
}

private fun writeMutatedEntry(
    archive: ZipFile,
    output: ZipOutputStream,
    entry: ZipEntry,
    className: String,
) {
    output.putNextEntry(ZipEntry(entry.name))
    val bytes = archive.getInputStream(entry).use { it.readBytes() }
    if (entry.name == className) bytes[0] = (bytes[0].toInt() xor 1).toByte()
    output.write(bytes)
    output.closeEntry()
}
