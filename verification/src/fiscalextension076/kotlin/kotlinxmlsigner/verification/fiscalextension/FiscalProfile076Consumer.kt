package kotlinxmlsigner.verification.fiscalextension

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.fiscal.Bpe100FiscalSignatures
import kotlinxmlsigner.fiscal.BpeFiscalException
import kotlinxmlsigner.fiscal.Cte400FiscalSignatures
import kotlinxmlsigner.fiscal.CteFiscalException
import kotlinxmlsigner.fiscal.Mdfe300FiscalSignatures
import kotlinxmlsigner.fiscal.MdfeFiscalException
import kotlinxmlsigner.fiscal.Nf3e100FiscalSignatures
import kotlinxmlsigner.fiscal.Nf3eFiscalException
import kotlinxmlsigner.fiscal.Nfcom100FiscalSignatures
import kotlinxmlsigner.fiscal.NfcomFiscalException
import kotlinxmlsigner.verification.fiscalextension.cte.cteInformationName
import kotlinxmlsigner.verification.fiscalextension.cte.cteRootName
import kotlinxmlsigner.verification.fiscalextension.cte.verifyCteIndependent
import kotlinxmlsigner.verification.fiscalextension.mdfe.mdfeInformationName
import kotlinxmlsigner.verification.fiscalextension.mdfe.mdfeRootName
import kotlinxmlsigner.verification.fiscalextension.mdfe.verifyMdfeIndependent

private const val COMMAND_ARGUMENTS = 3
private const val MATRIX_ROWS = 11
private const val ID_SUFFIX_WIDTH = 3
private const val TSV_FIELDS = 6
private const val TSV_INPUT_INDEX = 3
private const val CTE_PROFILE = "cte-400"
private const val MDFE_PROFILE = "mdfe-300"

internal object FiscalProfile076Consumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        require(args.size == COMMAND_ARGUMENTS)
        val cases = Files.readAllLines(Path.of(args[0])).map(::parseCase)
        check(
            cases.map { it.id } ==
                (1..MATRIX_ROWS).map { "FSV076" + it.toString().padStart(ID_SUFFIX_WIDTH, '0') },
        )
        val signing = readSigningFixture(Path.of(args[1]))
        val output = Path.of(args[2])
        for (case in cases) {
            val xml = Files.readString(case.input)
            val observation =
                when (case.choice) {
                    "omit-optional",
                    "local-month-rolling-utc" -> {
                        val signed = signAndVerify(case, xml, signing)
                        Files.writeString(output.resolve(case.id + ".xml"), signed)
                        "SIGNED_AND_VERIFIED"
                    }
                    "formatted-xml" -> {
                        require(case.profile == CTE_PROFILE)
                        expectRejection(case, "SIGNATURE_LAYOUT") { signCte(case, xml, signing) }
                        "SIGNATURE_LAYOUT"
                    }
                    "copy-key-from-another-approved-model" -> {
                        val pin = Files.readAllBytes(checkNotNull(case.pinnedLeaf))
                        expectRejection(case, "INVALID_IDENTITY") {
                            verifyForeignKey(case, xml, pin)
                        }
                        "INVALID_IDENTITY"
                    }
                    else -> {
                        error("Unexpected fixture choice: ${case.choice}")
                    }
                }
            System.out.println("PASS ${case.id} $observation")
        }
        Files.write(output.resolve("signer.der"), signing.certificate.encoded)
    }
}

private data class FiscalCase(
    val id: String,
    val profile: String,
    val choice: String,
    val input: Path,
    val accessKey: String,
    val pinnedLeaf: Path?,
)

private fun parseCase(line: String): FiscalCase {
    val fields = line.split('\t')
    require(fields.size == TSV_FIELDS)
    return FiscalCase(
        id = fields[0],
        profile = fields[1],
        choice = fields[2],
        input = Path.of(fields[TSV_INPUT_INDEX]),
        accessKey = fields[4],
        pinnedLeaf = fields[5].takeUnless { it == "-" }?.let(Path::of),
    )
}

private data class SigningFixture(val key: PrivateKey, val certificate: X509Certificate)

private fun readSigningFixture(path: Path): SigningFixture {
    val password = checkNotNull(System.getenv("KXS_CTE_CONFORMANCE_PASSWORD")).toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(path).use { store.load(it, password) }
        val key = store.getKey("signer", password)
        val leaf = store.getCertificate("signer")
        check(key is PrivateKey && leaf is X509Certificate)
        return SigningFixture(key, leaf)
    } finally {
        password.fill('\u0000')
    }
}

private suspend fun signCte(case: FiscalCase, xml: String, signing: SigningFixture): String =
    Cte400FiscalSignatures()
        .sign(
            xml = xml,
            expectedAccessKey = case.accessKey,
            privateKey = signing.key,
            publicKey = signing.certificate.publicKey,
            certificate = signing.certificate.encoded,
        )

private suspend fun signMdfe(case: FiscalCase, xml: String, signing: SigningFixture): String =
    Mdfe300FiscalSignatures()
        .sign(
            xml = xml,
            expectedAccessKey = case.accessKey,
            privateKey = signing.key,
            publicKey = signing.certificate.publicKey,
            certificate = signing.certificate.encoded,
        )

private suspend fun signAndVerify(case: FiscalCase, xml: String, signing: SigningFixture): String {
    val certificate = signing.certificate
    val hasSupplement = case.choice != "omit-optional"
    return when (case.profile) {
        CTE_PROFILE -> {
            val signed = signCte(case, xml, signing)
            val verified =
                Cte400FiscalSignatures()
                    .verifyIntegrity(
                        xml = signed,
                        expectedAccessKey = case.accessKey,
                        certificate = certificate.encoded,
                    )
            check(verified.xml == signed)
            checkTarget(
                target = verified.target,
                referenceUri = "#CTe${case.accessKey}",
                information = cteInformationName,
                parent = cteRootName,
            )
            verifyCteIndependent(
                unsigned = xml,
                signed = signed,
                accessKey = case.accessKey,
                certificate = certificate,
                expectSupplement = hasSupplement,
            )
            signed
        }
        MDFE_PROFILE -> {
            val signed = signMdfe(case, xml, signing)
            val verified =
                Mdfe300FiscalSignatures()
                    .verifyIntegrity(
                        xml = signed,
                        expectedAccessKey = case.accessKey,
                        certificate = certificate.encoded,
                    )
            check(verified.xml == signed)
            checkTarget(
                target = verified.target,
                referenceUri = "#MDFe${case.accessKey}",
                information = mdfeInformationName,
                parent = mdfeRootName,
            )
            verifyMdfeIndependent(
                unsigned = xml,
                signed = signed,
                accessKey = case.accessKey,
                certificate = certificate,
                expectSupplement = hasSupplement,
            )
            signed
        }
        else -> {
            error("Unexpected signing profile: ${case.profile}")
        }
    }
}

private fun checkTarget(
    target: XmlSameDocumentReferenceTarget,
    referenceUri: String,
    information: XmlExpandedName,
    parent: XmlExpandedName,
) {
    check(target.referenceUri == referenceUri)
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == information)
    check(target.location.expectedParentName == parent)
}

private suspend fun verifyForeignKey(case: FiscalCase, xml: String, pin: ByteArray) {
    when (case.profile) {
        CTE_PROFILE -> Cte400FiscalSignatures().verifyIntegrity(xml, case.accessKey, pin)
        MDFE_PROFILE -> Mdfe300FiscalSignatures().verifyIntegrity(xml, case.accessKey, pin)
        "bpe-100" -> Bpe100FiscalSignatures().verifyIntegrity(xml, case.accessKey, pin)
        "nf3e-100" -> Nf3e100FiscalSignatures().verifyIntegrity(xml, case.accessKey, pin)
        "nfcom-100" -> Nfcom100FiscalSignatures().verifyIntegrity(xml, case.accessKey, pin)
        else -> error("Unexpected verification profile: ${case.profile}")
    }
}

private suspend fun expectRejection(
    case: FiscalCase,
    expected: String,
    operation: suspend () -> Unit,
) {
    try {
        operation()
    } catch (failure: IllegalArgumentException) {
        val actual =
            when (case.profile) {
                CTE_PROFILE -> (failure as? CteFiscalException)?.reason
                MDFE_PROFILE -> (failure as? MdfeFiscalException)?.reason
                "bpe-100" -> (failure as? BpeFiscalException)?.reason
                "nf3e-100" -> (failure as? Nf3eFiscalException)?.reason
                "nfcom-100" -> (failure as? NfcomFiscalException)?.reason
                else -> null
            }
        check(actual?.name == expected) {
            "${case.id}: expected $expected, received ${actual?.name ?: "unrecognized rejection"}"
        }
        return
    }
    error("${case.id} returned an unexpected success")
}
