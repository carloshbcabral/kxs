package kotlinxmlsigner.qualification.asic

import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.AsicPackageKind
import kotlinxmlsigner.AsicPackageVerifier
import kotlinxmlsigner.AsicSignatureLocation
import kotlinxmlsigner.AsicVerificationMode
import kotlinxmlsigner.AsicVerificationRejection
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.qualification.asicfixture.AsicPublicFixtures
import kotlinxmlsigner.qualification.asicfixture.FIRST_PART
import kotlinxmlsigner.qualification.asicfixture.SECOND_PART
import kotlinxmlsigner.qualification.asicfixture.SIGNATURE_DOCUMENT
import kotlinxmlsigner.qualification.asicfixture.SIMPLE_PART
import kotlinxmlsigner.qualification.asicfixture.THIRD_PART

internal fun main(args: Array<String>) {
    val assets = File(args[0])
    val scratch = File(args[1])
    check(scratch.mkdir())
    try {
        val readAsset: (String) -> ByteArray = { File(assets, it).readBytes() }
        val report: (String) -> Unit = System.out::println
        AsicAndroidCases(readAsset, report).run(scratch)
        AsicPublicFixtures(scratch, readAsset).use { fixtures ->
            runBlocking { verifyOrdinaryArchives(fixtures, report) }
        }
    } finally {
        Files.delete(scratch.toPath())
    }
}

private suspend fun verifyOrdinaryArchives(fixtures: AsicPublicFixtures, report: (String) -> Unit) {
    val verifier = AsicPackageVerifier()
    val keys =
        mapOf(
            AsicSignatureLocation(SIGNATURE_DOCUMENT, signatureIndex = 0) to fixtures.firstKey,
            AsicSignatureLocation(SIGNATURE_DOCUMENT, signatureIndex = 1) to fixtures.secondKey,
        )
    for (id in listOf("AMIME001", "AMIME002")) {
        val opened = verifier.open(fixtures.ordinaryArchive("$id.asics"), AsicPackageKind.SIMPLE)
        check(opened.payloadNames() == listOf(SIMPLE_PART))
        val result = opened.verify(fixtures.firstKey, AsicVerificationMode.BASELINE_LAYOUT)
        check(result.signatures.single().integrity == XmlSignatureCheckState.VALID)
        check(result.coveredPayloads == listOf(SIMPLE_PART) && result.uncoveredPayloads.isEmpty())
        report("PASS $id")
    }
    for (id in listOf("AMIME003", "AMIME004")) {
        val opened = verifier.open(fixtures.ordinaryArchive("$id.asice"), AsicPackageKind.EXTENDED)
        val result = opened.verify(keys, AsicVerificationMode.GENERAL)
        check(result.signatures.take(2).all { it.integrity == XmlSignatureCheckState.VALID })
        check(result.signatures.last().rejection == AsicVerificationRejection.NO_CONFIGURED_KEY)
        check(result.coveredPayloads == listOf(FIRST_PART, SECOND_PART))
        check(result.uncoveredPayloads == listOf(THIRD_PART))
        report("PASS $id")
    }
}
