package kotlinxmlsigner.internal.payload

import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadReadException
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedComment
import kotlinxmlsigner.internal.c14n.CanonicalProjectedInstruction
import kotlinxmlsigner.internal.c14n.CanonicalProjectedText

internal suspend fun expectOutputRead(
    reason: XmlSignatureReceiptRejection,
    operation: suspend () -> Unit,
) {
    try {
        operation()
    } catch (failure: XmlPayloadReadException) {
        check(failure.reason == reason)
        check(failure.message == "Protected XML inspection rejected: ${reason.name}.")
        check(failure.cause == null && failure.suppressed.isEmpty())
        return
    }
    error("Expected the exact safe payload read rejection.")
}

internal suspend fun ovForeignElement() {
    val source = outputFixture(OutputFixture.FOREIGN)
    val foreign = outputFixture(OutputFixture.FOREIGN)
    check(source.snapshot !== foreign.snapshot)
    val reads = source.reads()
    var isPublished = false
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) {
        reads.read { work -> reads.element(foreign.projected, work) }
        isPublished = true
    }
    check(!isPublished)
}

internal suspend fun ovForeignAttribute() {
    val source = outputFixture(OutputFixture.FOREIGN)
    val foreign = outputFixture(OutputFixture.FOREIGN)
    val actual = source.projected.attributes.single()
    val foreignOwner = checkNotNull(foreign.projected.attributes.single().observedSource)
    val hostile =
        source.projected.copy(attributes = listOf(actual.copy(observedSource = foreignOwner)))
    val view = source.view(projection = hostile)
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) { view.attributes() }
}

internal suspend fun ovForeignText() {
    val source = outputFixture(OutputFixture.FOREIGN)
    val foreign = outputFixture(OutputFixture.FOREIGN)
    val actual = source.projected.children.first()
    val other = foreign.projected.children.first()
    check(actual is CanonicalProjectedText && other is CanonicalProjectedText)
    val hostile =
        source.projected.copy(
            children =
                listOf(actual.copy(observedSources = other.observedSources)) +
                    source.projected.children.drop(1),
        )
    val view = source.view(projection = hostile)
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) { view.content() }
}

internal suspend fun ovForeignOtherTraces() {
    val source = outputFixture(OutputFixture.FOREIGN)
    val foreign = outputFixture(OutputFixture.FOREIGN)
    val foreignComment =
        foreign.projected.children.filterIsInstance<CanonicalProjectedComment>().single()
    val foreignInstruction =
        foreign.projected.children.filterIsInstance<CanonicalProjectedInstruction>().single()
    val comment =
        source.projected.copy(
            children =
                source.projected.children.map { child ->
                    if (child is CanonicalProjectedComment) {
                        child.copy(observedSource = foreignComment.observedSource)
                    } else {
                        child
                    }
                },
        )
    val instruction =
        source.projected.copy(
            children =
                source.projected.children.map { child ->
                    if (child is CanonicalProjectedInstruction) {
                        child.copy(observedSource = foreignInstruction.observedSource)
                    } else {
                        child
                    }
                },
        )
    val parent = checkNotNull(source.projected.enclosingXmlContext)
    val context =
        source.projected.copy(
            enclosingXmlContext = parent.copy(observedElement = foreign.snapshot.rootKey),
        )
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) {
        source.view(comments = XmlPayloadComments.REQUIRE, projection = comment).content()
    }
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) {
        source.view(comments = XmlPayloadComments.REQUIRE, projection = instruction).content()
    }
    expectOutputRead(XmlSignatureReceiptRejection.INVALID_TRACE) {
        source.view(projection = context).enclosingXmlContext()
    }
}
