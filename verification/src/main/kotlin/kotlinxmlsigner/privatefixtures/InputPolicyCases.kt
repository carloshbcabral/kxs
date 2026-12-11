package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy

private const val INPUT_RSA_MINIMUM_BITS: Int = 2_048
private const val INPUT_RSA_MIDDLE_BITS: Int = 4_096
private const val INPUT_RSA_MAXIMUM_BITS: Int = 8_192
private const val INPUT_RSA_TOO_SMALL_BITS: Int = 1_024
private const val INPUT_RSA_BELOW_MINIMUM_BITS: Int = 2_047
private const val INPUT_RSA_ABOVE_MAXIMUM_BITS: Int = 8_193

internal fun inputPolicyCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC022") {
            zeroReferenceLimits()
            zeroSignatureLimits()
            zeroReceiptLimits()
        },
        ConstructorCase("IC023") {
            val defaults = XmlSignatureRsaPolicy()
            check(
                defaults.minimumBits == INPUT_RSA_MINIMUM_BITS &&
                    defaults.maximumBits == INPUT_RSA_MAXIMUM_BITS,
            )
            for (bits in
                listOf(INPUT_RSA_MINIMUM_BITS, INPUT_RSA_MIDDLE_BITS, INPUT_RSA_MAXIMUM_BITS)) {
                val equal = XmlSignatureRsaPolicy(minimumBits = bits, maximumBits = bits)
                check(equal.minimumBits == bits && equal.maximumBits == bits)
            }
        },
        ConstructorCase("IC024") {
            expectIllegalArgument { XmlSignatureRsaPolicy(minimumBits = INPUT_RSA_TOO_SMALL_BITS) }
            expectIllegalArgument {
                XmlSignatureRsaPolicy(minimumBits = INPUT_RSA_BELOW_MINIMUM_BITS)
            }
        },
        ConstructorCase("IC025") {
            expectIllegalArgument {
                XmlSignatureRsaPolicy(maximumBits = INPUT_RSA_ABOVE_MAXIMUM_BITS)
            }
        },
        ConstructorCase("IC026") {
            expectIllegalArgument {
                XmlSignatureRsaPolicy(
                    minimumBits = INPUT_RSA_MIDDLE_BITS,
                    maximumBits = INPUT_RSA_MINIMUM_BITS,
                )
            }
        },
    )

private fun zeroReferenceLimits() {
    val references =
        XmlSignatureReferenceLimits(
            maxUriUtf8Bytes = 0,
            maxIdValueUtf8Bytes = 0,
            maxIdClaims = 0,
            maxSelectionAtoms = 0,
            maxSelectionVisits = 0,
            maxNamespaceVisits = 0,
            maxRegistryEntries = 0,
        )
    check(
        listOf(
                references.maxUriUtf8Bytes,
                references.maxIdValueUtf8Bytes,
                references.maxIdClaims,
                references.maxSelectionAtoms,
                references.maxSelectionVisits,
                references.maxNamespaceVisits,
                references.maxRegistryEntries,
            )
            .all { it == 0 },
    )
}

private fun zeroSignatureLimits() {
    val signatures =
        XmlSignatureLimits(
            maxReferences = 0,
            maxTransformsPerReference = 0,
            maxSignedInfoBytes = 0,
            maxReferenceBytes = 0,
            maxCanonicalBytes = 0,
            maxSignatureLexicalCharacters = 0,
            maxSignatureBytes = 0,
            maxDigestLexicalCharacters = 0,
        )
    check(
        listOf(
                signatures.maxReferences,
                signatures.maxTransformsPerReference,
                signatures.maxSignedInfoBytes,
                signatures.maxReferenceBytes,
                signatures.maxCanonicalBytes,
                signatures.maxSignatureLexicalCharacters,
                signatures.maxSignatureBytes,
                signatures.maxDigestLexicalCharacters,
            )
            .all { it == 0 },
    )
}

private fun zeroReceiptLimits() {
    val receipts =
        XmlSignatureReceiptLimits(
            maxRequiredNamespaceBindings = 0,
            maxReceiptEvents = 0,
            maxReceiptTextCharacters = 0,
            maxReceiptWork = 0,
        )
    check(
        listOf(
                receipts.maxRequiredNamespaceBindings,
                receipts.maxReceiptEvents,
                receipts.maxReceiptTextCharacters,
                receipts.maxReceiptWork,
            )
            .all { it == 0 },
    )
}

internal fun inputReferenceNegativeCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC027") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxUriUtf8Bytes = -1) }
        },
        ConstructorCase("IC028") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxIdValueUtf8Bytes = -1) }
        },
        ConstructorCase("IC029") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxIdClaims = -1) }
        },
        ConstructorCase("IC030") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxSelectionAtoms = -1) }
        },
        ConstructorCase("IC031") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxSelectionVisits = -1) }
        },
        ConstructorCase("IC032") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxNamespaceVisits = -1) }
        },
        ConstructorCase("IC033") {
            expectIllegalArgument { XmlSignatureReferenceLimits(maxRegistryEntries = -1) }
        },
    )

internal fun inputSignatureNegativeCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC034") {
            expectIllegalArgument { XmlSignatureLimits(maxReferences = -1) }
        },
        ConstructorCase("IC035") {
            expectIllegalArgument { XmlSignatureLimits(maxTransformsPerReference = -1) }
        },
        ConstructorCase("IC036") {
            expectIllegalArgument { XmlSignatureLimits(maxSignedInfoBytes = -1) }
        },
        ConstructorCase("IC037") {
            expectIllegalArgument { XmlSignatureLimits(maxReferenceBytes = -1) }
        },
        ConstructorCase("IC038") {
            expectIllegalArgument { XmlSignatureLimits(maxCanonicalBytes = -1) }
        },
        ConstructorCase("IC039") {
            expectIllegalArgument { XmlSignatureLimits(maxSignatureLexicalCharacters = -1) }
        },
        ConstructorCase("IC040") {
            expectIllegalArgument { XmlSignatureLimits(maxSignatureBytes = -1) }
        },
        ConstructorCase("IC041") {
            expectIllegalArgument { XmlSignatureLimits(maxDigestLexicalCharacters = -1) }
        },
    )

internal fun inputReceiptNegativeCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC042") {
            expectIllegalArgument { XmlSignatureReceiptLimits(maxRequiredNamespaceBindings = -1) }
        },
        ConstructorCase("IC043") {
            expectIllegalArgument { XmlSignatureReceiptLimits(maxReceiptEvents = -1) }
        },
        ConstructorCase("IC044") {
            expectIllegalArgument { XmlSignatureReceiptLimits(maxReceiptTextCharacters = -1) }
        },
        ConstructorCase("IC045") {
            expectIllegalArgument { XmlSignatureReceiptLimits(maxReceiptWork = -1) }
        },
    )
