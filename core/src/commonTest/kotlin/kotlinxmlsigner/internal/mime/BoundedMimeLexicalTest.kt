package kotlinxmlsigner.internal.mime

import kotlin.test.Test
import kotlin.test.assertEquals

internal class BoundedMimeLexicalTest {
    @Test
    fun acceptsTokensAndQuotedPairs() {
        cases(
            BoundedMimeDisposition.SUPPORTED_LEXICAL_MINIMUM,
            "a/b",
            "application/vnd.example+xml; charset=UTF-8",
            " \tText (note) / Plain\t",
            "a/b() ; (key) name = (value) t; empty=\"\"",
            "(a (nested) \\) b) a/(x)b(comment)",
            """a/b;n="space tab${'\t'} ;\/ and \"quotes\""""",
            """a/b;p="escaped \\ and \("""",
            "a/b;one=1;two=2;three=3",
            "a/".padEnd(BoundedMimeLexical.MAXIMUM_CHARACTERS, '~'),
        )
    }

    @Test
    fun rejectsTruncatedSyntax() {
        cases(
            BoundedMimeDisposition.LEXICAL_REJECTED,
            "",
            " ",
            "/",
            "a",
            "a/",
            "/b",
            "a//b",
            "a:b",
            "a/ b c",
            "a/\u007f",
            "(a/b",
            "a(/b",
            "a/(b",
            "a/b(",
            "a/b(\\",
            "a/b(é)",
            "a/b)",
            "a/b;",
            "a/b;x",
            "a/b;x=",
            "a/b;x==1",
            "a/b;x(=1",
            "a/b;x=(",
            "a/b;x=\"",
            "a/b;x=\"\\",
            "a/b;x=\"é\"",
            """a/b;x="\é"""",
            "a/b;x=\"a\"z",
            "a/b\r",
            "a/b\r\n",
            "a/b\rX ",
            "a/b\r\nz",
            "a/b;x=\"\rX \"",
            "a/b; (x) =b",
            "a/b\r\n ;a=",
        )
    }

    @Test
    fun distinguishesOutsideSubset() {
        cases(
            BoundedMimeDisposition.UNSUPPORTED,
            "text/plain\r\n ",
            "text/\r\n\tplain",
            """text/plain;message="fold${'\r'}${'\n'} here"""",
            "text/plain(fold\r\n\there)",
            "text/plain(x\u007f)",
            """text/plain;x="line${'\n'}break"""",
            """text/plain;x="\${'\r'}"""",
        )
    }

    @Test
    fun checksLengthBeforeXmlScalars() {
        val limit = BoundedMimeLexical.MAXIMUM_CHARACTERS
        val supplementary = "\uD800\uDC00"
        cases(
            BoundedMimeDisposition.LIMIT_REJECTED,
            "\u0000".padEnd(limit + 1, 'x'),
            "a/".padEnd(limit - 1, 'x') + supplementary,
        )
        cases(
            BoundedMimeDisposition.XML_BOUNDARY_REJECTED,
            "a/b\u0000",
            "a/b\u001f",
            "a/b\uD800",
            "a/b\uDC00",
            "a/b\uD800x",
            "a/b\uFFFF",
            "a/b\uFFFE",
        )
        cases(
            BoundedMimeDisposition.LEXICAL_REJECTED,
            "a/\uD7FF",
            "a/\uE000",
            "a/\uFFFD",
            "a/\uDBFF\uDFFF",
            "a/".padEnd(limit - 2, 'x') + supplementary,
        )
    }

    private fun cases(expected: BoundedMimeDisposition, vararg values: String) {
        for (value in values) {
            assertEquals(
                expected = expected,
                actual = BoundedMimeLexical.classify(value),
                message = value,
            )
        }
    }
}
