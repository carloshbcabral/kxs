package kotlinxmlsigner.privatecoverage.signaturegap

import java.nio.file.Path
import java.security.MessageDigest

/**
 * Fixed public-only inputs, checked before any case is credited. Returned arrays are owned copies.
 */
internal class GapInputs(root: Path) {
    private val values: Map<String, ByteArray>

    init {
        val normalized = root.toAbsolutePath().normalize()
        values = EXPECTED.mapValues { (relative, expected) ->
            val bytes = boundedInput(normalized, relative)
            val actual =
                MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(separator = "") {
                    byte ->
                    byte.toUByte().toString(radix = 16).padStart(length = 2, padChar = '0')
                }
            check(actual == expected)
            bytes
        }
    }

    fun bytes(relative: String): ByteArray = checkNotNull(values[relative]).copyOf()

    private companion object {
        val EXPECTED: Map<String, String> =
            mapOf(
                "base/source.xml" to
                    "5033c6ea95a764873dd99eb8ef1f3bdffa34a2f5935f5e058ba20ccb5ae8be04",
                "base/signedinfo.c14n" to
                    "feb01b04f35d0ebb50dddacad3a4c104251a36eb568eb6f045a9c779b0d43629",
                "base/reference-0.c14n" to
                    "a7e8f384b1fd3f878708c5c8601468106e83f71392fcaa0eaa358d53bfabc694",
                "rsa8192/reference-0.c14n" to
                    "a7e8f384b1fd3f878708c5c8601468106e83f71392fcaa0eaa358d53bfabc694",
                "rsa8192/reference-0.digest" to
                    "a72224bf3bf4b7352d9d983f7829b901619f1b4df68fb49444180536b7a9a18f",
                "rsa8192/RSA8192.public.x509" to
                    "c8b15b2551a1f0ab783f7084ca047d4c4240cc5ad09981539c77cadde2e0f857",
                "rsa8192/signedinfo.c14n" to
                    "feb01b04f35d0ebb50dddacad3a4c104251a36eb568eb6f045a9c779b0d43629",
                "rsa8192/source.xml" to
                    "894e2ef9364633dbee54dccee04cebcb802c71ca9d746ffd707dc2d540be454c",
            )
    }
}
