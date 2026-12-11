package kotlinxmlsigner.privatefixtures.multisignature

import java.security.MessageDigest

private const val HEX_RADIX: Int = 16
private const val UNSIGNED_BYTE_MASK: Int = 255
private const val HEX_BYTE_CHARACTERS: Int = 2

internal fun appendCaptureDeclaration(value: AppendDocument): String = buildString {
    append("same-document-second-signature-targets-v1\n")
    append("sourceFixtureSha256\t${appendHash(value.oldSource.encodeToByteArray())}\n")
    val old = appendSignatures(value.oldSource).single()
    append("preservedSignedInfoSha256\t${appendHash(appendInfo(old).encodeToByteArray())}\n")
    append("preservedSignatureValueSha256\t${appendHash(appendValue(old))}\n")
    listOf(value.oldSigner, value.newSigner).forEachIndexed { signatureIndex, signer ->
        val signatureFields =
            listOf(
                "signature",
                signatureIndex.toString(),
                signer.slot.toString(),
                signer.role,
                signer.algorithm.uri,
                signer.targets.size.toString(),
            )
        append(signatureFields.joinToString(separator = '\t'.toString()))
        append('\n')
        signer.targets.forEachIndexed { referenceIndex, id ->
            val location = appendLocation(id)
            val parent = checkNotNull(location.expectedParentName)
            val fields =
                listOf(
                    "reference",
                    signatureIndex.toString(),
                    referenceIndex.toString(),
                    "#$id",
                    location.elementPath.joinToString("."),
                    location.expectedName.namespaceUri,
                    location.expectedName.localName,
                    parent.namespaceUri,
                    parent.localName,
                )
            check(fields.none { it.any { character -> character in "\t\r\n" } })
            append(fields.joinToString("\t"))
            append('\n')
        }
    }
}

internal fun appendHash(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { byte ->
        (byte.toInt() and UNSIGNED_BYTE_MASK).toString(HEX_RADIX).padStart(HEX_BYTE_CHARACTERS, '0')
    }
