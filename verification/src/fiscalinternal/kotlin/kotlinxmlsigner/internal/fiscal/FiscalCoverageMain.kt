package kotlinxmlsigner.internal.fiscal

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey

internal object FiscalCoverageMain {
    @JvmStatic
    fun main(args: Array<String>) {
        kotlinxmlsigner.internal.fiscal.main(args)
        val password =
            Files.readAllBytes(Paths.get(args[1]))
                .decodeToString()
                .trimEnd('\r', '\n')
                .toCharArray()
        try {
            val store = KeyStore.getInstance("PKCS12")
            Files.newInputStream(Paths.get(args[0])).use { store.load(it, password) }
            val alias = store.aliases().toList().single { store.isKeyEntry(it) }
            val cert = store.getCertificate(alias)
            val keys = KeyPair(cert.publicKey, store.getKey(alias, password) as PrivateKey)
            fiscalSigningCoverageControls(cert.encoded, keys).forEach(System.out::println)
            fiscalDocumentCoverageControls(cert.encoded, keys).forEach(System.out::println)
            fiscalRequestCoverageControls(cert.encoded, keys).forEach(System.out::println)
            val ec = Files.readAllBytes(Paths.get(args[0]).resolveSibling("p256.der"))
            fiscalKeyBranchControls(cert.encoded, keys, ec).forEach(System.out::println)
            fiscalDocumentBranchControls(cert.encoded, keys).forEach(System.out::println)
            fiscalRequestBranchControls(cert.encoded, keys).forEach(System.out::println)
        } finally {
            password.fill('\u0000')
        }
    }
}
