package kotlinxmlsigner.internal.payload

import java.util.Collections
import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalInstruction
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadContent
import kotlinxmlsigner.internal.c14n.CanonicalProjectedComment
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectedInstruction
import kotlinxmlsigner.internal.c14n.CanonicalProjectedNode
import kotlinxmlsigner.internal.c14n.CanonicalProjectedText
import kotlinxmlsigner.internal.xml.XmlSnapshotNodeKind

/** One query's scratch state only; no mutable buffer/list escapes the read operation. */
internal class PayloadContentReader(
    private val readContext: PayloadReadContext,
    private val work: PayloadQueryBudget,
    private val maximumText: Int,
) {
    private val result: MutableList<XmlPayloadContent> = ArrayList()
    private val text: StringBuilder = StringBuilder()

    internal fun read(values: List<CanonicalProjectedNode>): List<XmlPayloadContent> {
        work.step(values.size.toLong())
        for (value in values) {
            work.step()
            when (value) {
                is CanonicalProjectedText -> {
                    work.step(value.observedSources.size.toLong())
                    for (source in value.observedSources) {
                        readContext.validateNode(source, XmlSnapshotNodeKind.TEXT, work)
                    }
                    work.appendText(text, value.value, maximumText)
                }
                is CanonicalProjectedComment -> {
                    readContext.validateNode(
                        value.observedSource,
                        XmlSnapshotNodeKind.COMMENT,
                        work,
                    )
                    if (readContext.commentsPolicy == XmlPayloadComments.REQUIRE) {
                        flushText()
                        result.add(XmlCanonicalComment(value.value))
                    }
                }
                is CanonicalProjectedElement -> {
                    flushText()
                    result.add(readContext.element(value, work))
                }
                is CanonicalProjectedInstruction -> {
                    readContext.validateNode(
                        value.observedSource,
                        XmlSnapshotNodeKind.INSTRUCTION,
                        work,
                    )
                    flushText()
                    result.add(
                        XmlCanonicalInstruction(target = value.target, canonicalValue = value.data),
                    )
                }
            }
        }
        flushText()
        return Collections.unmodifiableList(result)
    }

    private fun flushText(): Unit {
        work.step()
        if (text.isNotEmpty()) {
            work.step(text.length.toLong())
            result.add(XmlCanonicalText(text.toString()))
            text.clear()
        }
    }
}
