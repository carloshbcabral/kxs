package kotlinxmlsigner.privatefixtures.ecengine

import java.security.KeyPair
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCanonicalizationAlgorithm
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.XmlWholeDocumentReference

internal class EnginePublicCases(
    private val record: (String) -> Unit,
    private val artifact: (String, ByteArray) -> Unit,
) {
    val keys: Map<Int, KeyPair> = listOf(256, 384, 521).associateWith(::ecKey)
    private val creator = XmlSignatureCreator()
    private val verifier = XmlSignatureVerifier()
    private var generated: Int = 0
    var baseXml: String = ""
        private set

    suspend fun run(): Unit {
        for ((curve, key) in keys) {
            for (method in
                XmlSignatureAlgorithm.entries.filter { it != XmlSignatureAlgorithm.RSA_SHA256 }) {
                runOptions(key = key, method = method, curve = curve)
            }
        }
        runOptions(key = rsaKey(), method = null, curve = 0)
    }

    private suspend fun runOptions(key: KeyPair, method: XmlSignatureAlgorithm?, curve: Int): Unit {
        for (canonicalization in XmlSignatureCanonicalizationAlgorithm.entries) {
            for (reference in XmlWholeDocumentReference.entries) {
                val options =
                    if (method == null) {
                        XmlEnvelopedSignatureOptions(
                            signedInfoCanonicalization = canonicalization,
                            referenceCanonicalization = canonicalization,
                            reference = reference,
                        )
                    } else {
                        XmlEnvelopedSignatureOptions(
                            signedInfoCanonicalization = canonicalization,
                            referenceCanonicalization = canonicalization,
                            reference = reference,
                            signatureAlgorithm = method,
                        )
                    }
                val xml =
                    checkedXml(
                        creator.createEnveloped(
                            xml = SOURCE,
                            privateKey = key.private,
                            publicKey = key.public,
                            options = options,
                        ),
                    )
                check(xml.contains("<!--retained-->"))
                check(xml.contains("<?before retained?>"))
                check(xml.contains("Algorithm=\"${options.signatureAlgorithm.uri}\""))
                check(xml.contains("Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\""))
                requireValid(verifier.verify(xml, key.public, requirement()))
                val expectedWidth = if (curve == 0) 256 else 2 * ((curve + 7) / 8)
                check(rawSignature(xml).size == expectedWidth)
                if (baseXml.isEmpty()) baseXml = xml
                generated++
                val id = "EI" + generated.toString().padStart(3, '0')
                artifact("$id/document.xml", xml.toByteArray(Charsets.UTF_8))
                artifact("$id/public-key.x509", key.public.encoded)
                record("PUBLIC_METHOD_REFERENCE_AND_PAYLOAD_VALID")
            }
        }
    }
}
