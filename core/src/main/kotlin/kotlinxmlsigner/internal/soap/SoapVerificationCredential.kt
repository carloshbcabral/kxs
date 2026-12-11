package kotlinxmlsigner.internal.soap

import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal sealed interface SoapVerificationCredential {
    data class Key(val key: PublicKey) : SoapVerificationCredential

    class Pinned(private val certificate: X509Certificate) : SoapVerificationCredential {
        fun selectToken(tree: SignatureTree, signature: XmlNodeKey): SoapX509Token =
            SoapX509TokenSelection(tree)
                .select(signature = signature, expectedCertificate = certificate)
    }
}
