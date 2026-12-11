package kotlinxmlsigner.internal.xml

/** Runs without a parser, a network stack or a platform URI oracle. */
public fun main() {
    val absolute =
        listOf(
            "urn:Example:a/../b",
            "s:?",
            "s:/",
            "s://?",
            "s://#",
            "s://reg_name:service/path",
            "s://a@b@c/path",
            "s://[::]",
            "s://[::1]:",
            "s://[2001:db8::1]:2147483647/",
            "s://[fe80::1%25eth0]/",
            "s://[::%en_0.1]",
            "s://[::%en_0]",
            "s://[::%en.1]",
            "s://[1:2:3:4:5:6:7:8]/",
            "s://u%40host@[::ffff:192.0.2.255]/",
            "s:/a%2fb?[q]#[f]",
            "s:[opaque]",
            "A+9.-:café/😀",
        )
    val invalid =
        listOf(
            "",
            "a/b",
            "1s:a",
            "s:",
            "s:#",
            "s://",
            "s:/[q]",
            "s:%",
            "s:x#y#z",
            "s:/a?%0g",
            "s://[::1]:2147483648/",
            "s://[::1%]/",
            "s://[::%x-y]",
            "s://[1::2::3]/",
            "s://[1:2:3:4:5:6:7:8::]/",
            "s://[::ffff:192.0.2.256]/",
            "s://[::ffff:192.0.2.2147483648]/",
            "s://[::ffff:192.0.2]/",
            "s://[::1]suffix/",
            "s://user@@[::1]/",
            "urn:a\u0085b",
            "urn:a\u00a0b",
        )
    for (uri in absolute) check(isAbsoluteNamespaceUri(uri)) { "Rejected absolute namespace $uri" }
    for (uri in invalid) check(!isAbsoluteNamespaceUri(uri)) { "Accepted invalid namespace $uri" }
    println("Checked ${absolute.size} absolute and ${invalid.size} invalid namespace URIs.")
}
