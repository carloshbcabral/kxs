package kotlinxmlsigner.verification

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalByteOutput
import kotlinxmlsigner.internal.c14n.CanonicalCharacters
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.c14n.CanonicalNamespaces
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlText

private const val RESERVED_XMLNS_PREFIX: String = "xmlns"
private const val SHARED_NAMESPACE: String = "urn:x"
private const val WRONG_RESERVED_NAMESPACE: String = "urn:wrong"
private const val EMPTY_DOCUMENT: String = "<r></r>"
private const val PREFIX_URI: String = "urn:a"

/** Runs original internal-model boundaries separately from the document conformance matrix. */
public fun runCanonicalWriterProbe(): String = WriterBoundaryChecks().run()

/** Standalone host-development entry point for independent coverage collection. */
internal object CanonicalWriterProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit {
        require(arguments.isEmpty()) { "This writer probe accepts no arguments." }
        System.out.println(runCanonicalWriterProbe())
    }
}

private inline fun <reified T : Throwable> expect(operation: () -> Unit): T {
    try {
        operation()
    } catch (expectedFailure: Throwable) {
        return T::class.java.cast(expectedFailure)
    }
    error("Expected boundary rejection; a value escaped.")
}

private class WriterBoundaryChecks {
    private val namespaceBindings =
        listOf(
            listOf(XmlNamespace(prefix = "p", uri = "relative")),
            listOf(XmlNamespace(prefix = "p", uri = "urn:%ZZ")),
            listOf(XmlNamespace(prefix = "p", uri = "")),
            listOf(XmlNamespace(prefix = "xml", uri = WRONG_RESERVED_NAMESPACE)),
            listOf(XmlNamespace(prefix = RESERVED_XMLNS_PREFIX, uri = WRONG_RESERVED_NAMESPACE)),
            listOf(XmlNamespace(prefix = "", uri = "http://www.w3.org/2000/xmlns/")),
            listOf(XmlNamespace(prefix = "p", uri = "http://www.w3.org/XML/1998/namespace")),
            listOf(
                XmlNamespace(prefix = "p", uri = PREFIX_URI),
                XmlNamespace(prefix = "p", uri = "urn:b"),
            ),
        )
    private val namespaceFailures =
        namespaceBindings.map { element(namespaces = it) } +
            listOf(
                element(name = XmlName(namespaceUri = "", localName = "r", prefix = "p")),
                element(
                    name = XmlName(namespaceUri = "urn:missing", localName = "r", prefix = "p"),
                ),
                element(
                    attributes =
                        listOf(
                            XmlAttribute(
                                XmlName(
                                    namespaceUri = SHARED_NAMESPACE,
                                    localName = "a",
                                    prefix = "",
                                ),
                                "1",
                            ),
                        ),
                ),
                element(
                    attributes =
                        listOf(
                            XmlAttribute(
                                XmlName(
                                    namespaceUri = "",
                                    localName = RESERVED_XMLNS_PREFIX,
                                    prefix = "",
                                ),
                                SHARED_NAMESPACE,
                            ),
                        ),
                ),
                element(
                    attributes =
                        listOf(
                            XmlAttribute(
                                XmlName(
                                    namespaceUri = SHARED_NAMESPACE,
                                    localName = "a",
                                    prefix = RESERVED_XMLNS_PREFIX,
                                ),
                                "1",
                            ),
                        ),
                ),
            )

    fun run(): String {
        val passed =
            namespaceGuards() +
                namespaceOrdering() +
                prefixOrderingBoundaries() +
                documentGuards() +
                characterBoundaries() +
                outputBoundaries() +
                cancellationAndOwnership()
        check(passed.size == passed.distinct().size && passed.isNotEmpty())
        return """{"completed":true,"allPassed":true,"matrix":"canonical-writer-boundaries-v1","cases":[""" +
            passed.joinToString(",") { """{"id":"$it","status":"PASS"}""" } +
            "]}"
    }

    private fun element(
        name: XmlName = XmlName(namespaceUri = "", localName = "r", prefix = ""),
        namespaces: List<XmlNamespace> = emptyList(),
        attributes: List<XmlAttribute> = emptyList(),
        children: List<XmlNode> = emptyList(),
    ): XmlElement =
        XmlElement(
            name = name,
            namespaces = namespaces,
            attributes = attributes,
            children = children,
        )

    private fun attribute(
        localName: String,
        value: String,
        uri: String = "",
        prefix: String = "",
    ): XmlAttribute =
        XmlAttribute(XmlName(namespaceUri = uri, localName = localName, prefix = prefix), value)

    private fun write(
        nodes: List<XmlNode> = listOf(element()),
        maximum: Int = 1_000_000,
        comments: Boolean = false,
        checkpoint: () -> Unit = {},
    ): ByteArray =
        CanonicalDocumentWriter.write(
            document = XmlDocument(nodes),
            includeComments = comments,
            maxOutputBytes = maximum,
            checkpoint = checkpoint,
        )

    private fun namespaceGuards(): List<String> {
        val passed = namespaceFailures.mapIndexed { index, node ->
            check(
                expect<XmlProcessingException> { write(listOf(node)) }.reason ==
                    XmlRejection.INVALID_NAMESPACE,
            )
            "WN${index + 1}"
        }
        val duplicate =
            element(
                namespaces =
                    listOf(
                        XmlNamespace(prefix = "a", uri = SHARED_NAMESPACE),
                        XmlNamespace(prefix = "b", uri = SHARED_NAMESPACE),
                    ),
                attributes =
                    listOf(
                        XmlAttribute(
                            XmlName(namespaceUri = SHARED_NAMESPACE, localName = "x", prefix = "a"),
                            "1",
                        ),
                        XmlAttribute(
                            XmlName(namespaceUri = SHARED_NAMESPACE, localName = "x", prefix = "b"),
                            "2",
                        ),
                    ),
            )
        check(
            expect<XmlProcessingException> { write(listOf(duplicate)) }.reason ==
                XmlRejection.DUPLICATE_ATTRIBUTE,
        )
        return passed + "WN14"
    }

    private fun namespaceOrdering(): List<String> {
        val bmp = "\uF900"
        val supplementary = "\uD800\uDC00"
        val prefixes =
            element(
                namespaces =
                    listOf(
                        XmlNamespace(prefix = supplementary, uri = "urn:supp"),
                        XmlNamespace(prefix = bmp, uri = "urn:bmp"),
                        XmlNamespace(prefix = "", uri = ""),
                    ),
            )
        check(
            write(listOf(prefixes)).decodeToString() ==
                """<r xmlns:$bmp="urn:bmp" xmlns:$supplementary="urn:supp"></r>""",
        )
        val namespaces =
            listOf(
                XmlNamespace(prefix = "a", uri = "urn:$supplementary"),
                XmlNamespace(prefix = "b", uri = "urn:$bmp"),
            )
        val attributes =
            listOf(
                attribute(localName = "z", value = "a", uri = "urn:$supplementary", prefix = "a"),
                attribute(localName = "z", value = "b", uri = "urn:$bmp", prefix = "b"),
            )
        val uriOrder = element(namespaces = namespaces, attributes = attributes)
        check(
            write(listOf(uriOrder)).decodeToString() ==
                """<r xmlns:a="urn:$supplementary" xmlns:b="urn:$bmp" b:z="b" a:z="a"></r>""",
        )
        val localOrder =
            element(
                attributes =
                    listOf(
                        attribute(localName = supplementary, value = "s"),
                        attribute(localName = bmp, value = "b"),
                    ),
            )
        check(
            write(listOf(localOrder)).decodeToString() == """<r $bmp="b" $supplementary="s"></r>""",
        )
        return listOf("NS1", "NS2", "NS3")
    }

    private fun prefixOrderingBoundaries(): List<String> {
        val short = XmlNamespace(prefix = "a", uri = PREFIX_URI)
        val longer = XmlNamespace(prefix = "aa", uri = "urn:aa")
        val comparison = CanonicalNamespaces.namespaceOrder {}
        check(comparison.compare(short, longer) < 0)
        check(comparison.compare(longer, short) > 0)
        check(comparison.compare(short, short) == 0)
        val namespaceRoot = element(namespaces = listOf(longer, short))
        check(
            write(listOf(namespaceRoot)).decodeToString() ==
                """<r xmlns:a="urn:a" xmlns:aa="urn:aa"></r>""",
        )
        val uriRoot =
            element(
                namespaces = listOf(longer, short),
                attributes =
                    listOf(
                        attribute(
                            localName = "x",
                            value = "long",
                            uri = longer.uri,
                            prefix = longer.prefix,
                        ),
                        attribute(
                            localName = "x",
                            value = "short",
                            uri = short.uri,
                            prefix = short.prefix,
                        ),
                    ),
            )
        check(
            write(listOf(uriRoot)).decodeToString() ==
                """<r xmlns:a="urn:a" xmlns:aa="urn:aa" a:x="short" aa:x="long"></r>""",
        )
        return listOf("NS4", "NS5")
    }

    private fun documentGuards(): List<String> {
        val malformed =
            listOf(
                emptyList(),
                listOf(element(), element()),
                listOf(XmlText("x"), element()),
                listOf(element(children = listOf(XmlComment("bad--data")))),
                listOf(element(children = listOf(XmlComment("bad-")))),
                listOf(element(children = listOf(XmlInstruction(target = "", data = "")))),
                listOf(element(children = listOf(XmlInstruction(target = "XML", data = "")))),
                listOf(element(children = listOf(XmlInstruction(target = "p", data = "?>")))),
            )
        val passed = malformed.mapIndexed { index, nodes ->
            check(
                expect<XmlProcessingException> { write(nodes, comments = true) }.reason ==
                    XmlRejection.MALFORMED_XML,
            )
            "WM${index + 1}"
        }
        check(
            write(listOf(XmlText(" \t\r\n"), element(), XmlText(" \n"))).decodeToString() ==
                EMPTY_DOCUMENT,
        )
        val rawData = "&<>\t\n\r"
        val root =
            element(
                children =
                    listOf(XmlComment(rawData), XmlInstruction(target = "p", data = rawData)),
            )
        check(
            write(listOf(root), comments = true).decodeToString() ==
                "<r><!--$rawData--><?p $rawData?></r>",
        )
        check(write(listOf(root)).decodeToString() == "<r><?p $rawData?></r>")
        return passed + listOf("WM9", "WM10", "WM11")
    }

    private fun characterBoundaries(): List<String> {
        val malformed = listOf("\uD800", "\uDC00", "\uD800a")
        val passed = malformed.mapIndexed { index, value ->
            expect<InvalidUnicodeSequence> { CanonicalCharacters.text(value, maxOutputBytes = 100) }
            expect<InvalidUnicodeSequence> {
                CanonicalCharacters.attribute(value, maxOutputBytes = 100)
            }
            expect<InvalidUnicodeSequence> {
                write(
                    listOf(element(children = listOf(XmlInstruction(target = "p", data = value)))),
                )
            }
            "CE${index + 1}"
        }
        for (value in listOf("\u0000", "\u000B", "\uFFFE", "\uFFFF")) {
            expect<InvalidXmlCharacter> { CanonicalCharacters.text(value, maxOutputBytes = 100) }
            expect<InvalidXmlCharacter> {
                CanonicalCharacters.attribute(value, maxOutputBytes = 100)
            }
            expect<InvalidXmlCharacter> {
                write(listOf(element(children = listOf(XmlComment(value)))), comments = true)
            }
        }
        val longValue = "é".repeat(n = 2_047) + "😀漢&"
        val expectedText = ("é".repeat(n = 2_047) + "😀漢&amp;").encodeToByteArray()
        check(CanonicalCharacters.text(longValue, expectedText.size).contentEquals(expectedText))
        check(
            CanonicalCharacters.attribute(longValue, expectedText.size).contentEquals(expectedText),
        )
        expect<CanonicalOutputLimitExceeded> {
            CanonicalCharacters.text(longValue, expectedText.size - 1)
        }
        check(CanonicalCharacters.text("", 0).isEmpty())
        check(CanonicalCharacters.attribute("", 0).isEmpty())
        expect<IllegalArgumentException> { CanonicalCharacters.text("", -1) }
        expect<IllegalArgumentException> { CanonicalCharacters.attribute("", -1) }
        return passed + listOf("CE4", "CE5", "CE6", "CE7", "CE8", "CE9", "CE10")
    }

    private fun outputBoundaries(): List<String> {
        expect<CanonicalOutputLimitExceeded> { write(maximum = 0) }
        expect<CanonicalOutputLimitExceeded> { write(maximum = 6) }
        expect<IllegalArgumentException> { write(maximum = -1) }
        check(write(maximum = 7).decodeToString() == EMPTY_DOCUMENT)
        val value = "a".repeat(n = 1_023) + "😀&"
        val root =
            element(children = listOf(XmlText(value), XmlInstruction(target = "p", data = value)))
        val expected = "<r>" + "a".repeat(n = 1_023) + "😀&amp;<?p $value?></r>"
        check(
            write(listOf(root), maximum = expected.encodeToByteArray().size).decodeToString() ==
                expected,
        )
        expect<CanonicalOutputLimitExceeded> {
            write(listOf(root), maximum = expected.encodeToByteArray().size - 1)
        }
        val narrow = CanonicalByteOutput(1_500) {}
        narrow.raw("x".repeat(n = 1_000))
        narrow.raw("y".repeat(n = 500))
        check(narrow.result().decodeToString() == "x".repeat(n = 1_000) + "y".repeat(n = 500))
        val wide = CanonicalByteOutput(5_000) {}
        wide.raw("")
        wide.text("")
        wide.attribute("")
        wide.raw("a".repeat(n = 3_500))
        check(wide.result().decodeToString() == "a".repeat(n = 3_500))
        val escaped =
            XmlAttribute(
                XmlName(namespaceUri = "", localName = "a", prefix = ""),
                "a".repeat(n = 1_023) + "😀&",
            )
        val attributeRoot = element(attributes = listOf(escaped))
        val attributeExpected = "<r a=\"" + "a".repeat(n = 1_023) + "😀&amp;\"></r>"
        check(write(listOf(attributeRoot)).decodeToString() == attributeExpected)
        val outputCases = 9
        return (1..outputCases).map { "OB$it" }
    }

    private fun cancellationAndOwnership(): List<String> {
        val canceled = CancellationException("Synthetic writer cancellation")
        var checks = 0
        var cancelAt = 1
        val checkpoint = {
            checks += 1
            if (checks == cancelAt) throw canceled
        }
        check(expect<CancellationException> { write(checkpoint = checkpoint) } === canceled)
        checks = 0
        cancelAt = 2
        val chunkOutput = CanonicalByteOutput(maximum = 100_000, checkpoint = checkpoint)
        check(
            expect<CancellationException> { chunkOutput.raw("x".repeat(n = 10_000)) } === canceled,
        )
        check(checks == cancelAt)
        checks = 0
        cancelAt = 1
        val finalOutput = CanonicalByteOutput(maximum = 0, checkpoint = checkpoint)
        check(expect<CancellationException> { finalOutput.result() } === canceled)
        val prefix = "p".repeat(n = 3_000)
        val sortable =
            element(
                namespaces =
                    listOf(
                        XmlNamespace(prefix = prefix + "a", uri = PREFIX_URI),
                        XmlNamespace(prefix = prefix + "b", uri = "urn:b"),
                    ),
            )
        checks = 0
        val sortCancellation = 1_000
        cancelAt = sortCancellation
        check(
            expect<CancellationException> { write(listOf(sortable), checkpoint = checkpoint) } ===
                canceled,
        )
        check(checks == cancelAt)
        val first = write()
        first[0] = 0
        check(write().decodeToString() == EMPTY_DOCUMENT)
        var deepRoot = element()
        val depth = 20_000
        repeat(times = depth - 1) { deepRoot = element(children = listOf(deepRoot)) }
        check(
            write(listOf(deepRoot)).decodeToString() ==
                "<r>".repeat(n = depth) + "</r>".repeat(n = depth),
        )
        val cancellationCases = 6
        return (1..cancellationCases).map { "CO$it" }
    }
}
