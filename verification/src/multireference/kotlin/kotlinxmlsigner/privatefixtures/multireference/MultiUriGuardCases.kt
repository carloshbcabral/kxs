package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureReferenceLimits

internal class MultiUriGuardCases(private val guard: MultiGuardRunner) {
    suspend fun run(): Unit {
        val uris =
            listOf(
                "https://example.invalid/A",
                "#xpointer(id('A'))",
                "#%41",
                " #A ",
                "",
                "#%GG",
                "#\uD800",
            )
        for ((offset, uri) in uris.withIndex()) {
            val id = "C" + (offset + 17).toString().padStart(2, '0')
            val expected =
                if (offset >= 5) "REFERENCE.MALFORMED_REFERENCE" else MULTI_REFERENCE_UNSUPPORTED
            guard.reject(
                id,
                expected,
                MultiGuardConfiguration(
                    targets = listOf(XmlSameDocumentReferenceTarget(uri, multiLocation("A"))),
                ),
            )
        }
        guard.reject(
            id = "C24",
            expected = "REFERENCE.REFERENCE_LIMIT",
            configuration =
                MultiGuardConfiguration(
                    targets = listOf(multiTarget("A")),
                    references = XmlSignatureReferenceLimits(maxUriUtf8Bytes = 1),
                ),
        )
    }
}
