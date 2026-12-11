package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class MultiKeyLifecycleCases(private val fixture: MultiFixture) {
    private val options: XmlSameDocumentSignatureOptions
        get() = XmlSameDocumentSignatureOptions(listOf(multiTarget("A"), multiTarget("B")))

    suspend fun first(): Unit {
        fixture.row("F01") {
            val pair = fixture.keys(MULTI_RSA)
            multiCreationFailure(
                fixture.create(
                    xml = fixture.text(MULTI_DEFAULT_ASSET),
                    options = options,
                    pair = pair,
                    privateKey = fixture.keys(MULTI_EC256_ROLE).private,
                ),
                "SIGNATURE.KEY_TYPE",
            )
            listOf("SIGNATURE.KEY_TYPE", "CREATED_XML=false", "NATIVE_PRIVATE_HANDLE=true")
        }
        fixture.row("F02") {
            val pair = fixture.keys(MULTI_RSA)
            multiCreationFailure(
                fixture.create(
                    xml = fixture.text(MULTI_DEFAULT_ASSET),
                    options = options,
                    pair = pair,
                    privateKey = fixture.keys("RSA_2048_02").private,
                ),
                "SIGNATURE.SIGNATURE_PROCESSING_FAILURE",
            )
            listOf(
                "SIGNATURE.SIGNATURE_PROCESSING_FAILURE",
                "CREATED_XML=false",
                "NATIVE_PRIVATE_HANDLE=true",
            )
        }
        fixture.row("F03") {
            val key = MultiPrivateProbe {
                throw IllegalStateException("Synthetic private getter failure.")
            }
            multiCreationFailure(
                fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key),
                "SIGNATURE.KEY_UNUSABLE",
            )
            check(key.algorithmReads.get() == 1 && key.exportReads.get() == 0)
            listOf(
                "SIGNATURE.KEY_UNUSABLE",
                "PRIVATE_READS=${key.algorithmReads.get()}",
                "EXPORT_READS=${key.exportReads.get()}",
            )
        }
    }

    suspend fun harmlessError(): Unit =
        fixture.row("F13") {
            val expected = AssertionError("Synthetic harmless key-access assertion.")
            val key = MultiPrivateProbe { throw expected }
            var isSameError = false
            try {
                fixture.create(fixture.text(MULTI_DEFAULT_ASSET), options, privateKey = key)
            } catch (observed: AssertionError) {
                isSameError = observed === expected
            }
            check(isSameError && key.algorithmReads.get() == 1 && key.exportReads.get() == 0)
            listOf(
                "SAME_ERROR=$isSameError",
                "PRIVATE_READS=${key.algorithmReads.get()}",
                "EXPORT_READS=${key.exportReads.get()}",
            )
        }
}
