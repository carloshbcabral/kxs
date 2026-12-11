package kotlinxmlsigner.privatefixtures.multireference

internal fun multiReplace(xml: String, old: String, replacement: String): String {
    check(old.isNotEmpty() && xml.indexOf(old) >= 0 && xml.indexOf(old) == xml.lastIndexOf(old))
    return xml.replace(oldValue = old, newValue = replacement)
}

internal fun multiSignatureValue(xml: String): String {
    val begin = "<kxsds:SignatureValue>"
    val end = "</kxsds:SignatureValue>"
    check(xml.indexOf(begin) == xml.lastIndexOf(begin) && begin in xml && end in xml)
    return xml.substringAfter(begin).substringBefore(end)
}

internal fun multiElement(xml: String, name: String): String {
    val begin = "<p:$name "
    val end = "</p:$name>"
    val start = xml.indexOf(begin)
    check(start >= 0 && start == xml.lastIndexOf(begin))
    val finish = xml.indexOf(end, start)
    check(finish >= start)
    return xml.substring(startIndex = start, endIndex = finish + end.length)
}
