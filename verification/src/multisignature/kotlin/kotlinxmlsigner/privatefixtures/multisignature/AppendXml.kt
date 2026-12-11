package kotlinxmlsigner.privatefixtures.multisignature

import java.security.MessageDigest
import java.util.Base64

private const val SIGNATURE_START: String = "<kxsds:Signature "
private const val SIGNATURE_END: String = "</kxsds:Signature>"
private const val INFO_START: String = "<kxsds:SignedInfo>"
private const val INFO_END: String = "</kxsds:SignedInfo>"
private const val VALUE_START: String = "<kxsds:SignatureValue>"
private const val VALUE_END: String = "</kxsds:SignatureValue>"

/** Fixed fixture transport only; product XML parsing is never implemented in this test helper. */
internal fun appendSignatures(xml: String): List<String> {
    val result = mutableListOf<String>()
    var offset = 0
    while (true) {
        val start = xml.indexOf(SIGNATURE_START, offset)
        if (start < 0) {
            return result
        }
        val end = xml.indexOf(SIGNATURE_END, start)
        check(end >= start)
        offset = end + SIGNATURE_END.length
        result.add(xml.substring(startIndex = start, endIndex = offset))
    }
}

internal fun appendInfo(signature: String): String {
    check(signature.indexOf(INFO_START) == signature.lastIndexOf(INFO_START))
    check(INFO_START in signature && INFO_END in signature)
    return "<kxsds:SignedInfo xmlns:kxsds=\"$APPEND_DS\">" +
        signature.substringAfter(INFO_START).substringBefore(INFO_END) +
        INFO_END
}

internal fun appendValue(signature: String): ByteArray {
    check(signature.indexOf(VALUE_START) == signature.lastIndexOf(VALUE_START))
    check(VALUE_START in signature && VALUE_END in signature)
    return Base64.getDecoder()
        .decode(signature.substringAfter(VALUE_START).substringBefore(VALUE_END))
}

internal fun appendPreserved(oldSource: String, finalXml: String): Unit {
    val before = appendSignatures(oldSource).single()
    val after = appendSignatures(finalXml)
    check(after.size == AppendTotals.NEW_SLOT)
    check(appendInfo(before) == appendInfo(after.first()))
    check(MessageDigest.isEqual(appendValue(before), appendValue(after.first())))
}

internal fun appendReplaceOnce(xml: String, old: String, replacement: String): String {
    check(old.isNotEmpty() && xml.indexOf(old) >= 0 && xml.indexOf(old) == xml.lastIndexOf(old))
    return xml.replace(oldValue = old, newValue = replacement)
}

internal fun appendChangeSignature(xml: String, index: Int, change: (String) -> String): String {
    val signatures = appendSignatures(xml)
    check(index in signatures.indices)
    val original = signatures[index]
    val start = signatures.take(index).sumOf { it.length }
    val position = xml.indexOf(original, start)
    check(position >= 0)
    return xml.replaceRange(
        startIndex = position,
        endIndex = position + original.length,
        replacement = change(original),
    )
}

internal fun appendWrongValue(signature: String): String {
    val value = appendValue(signature)
    value[0] = (value[0].toInt() xor 1).toByte()
    val old = signature.substringAfter(VALUE_START).substringBefore(VALUE_END)
    return appendReplaceOnce(
        xml = signature,
        old = old,
        replacement = Base64.getEncoder().encodeToString(value),
    )
}

internal fun appendZeroNewValue(xml: String): String =
    appendChangeSignature(xml, 1) { signature ->
        val old = signature.substringAfter(VALUE_START).substringBefore(VALUE_END)
        val zero = Base64.getEncoder().encodeToString(ByteArray(AppendGoldens.SIGNATURE_BYTES))
        appendReplaceOnce(xml = signature, old = old, replacement = zero)
    }
