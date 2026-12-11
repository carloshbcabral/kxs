package kotlinxmlsigner.internal.payload

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedAttribute

private const val OV_FRESH_QUERY_REPETITIONS: Int = 8

internal suspend fun ovFreshQueryBudget() {
    val view =
        outputFixture(OutputFixture.TINY_TEXT)
            .view(
                limits =
                    XmlSignatureReceiptLimits(maxReceiptWork = 12, maxReceiptTextCharacters = 2),
            )
    repeat(OV_FRESH_QUERY_REPETITIONS) {
        val text = view.content().single()
        check(text is XmlCanonicalText && text.canonicalValue == "ab")
    }
}

internal suspend fun ovConcurrentQueries(): Unit = coroutineScope {
    val view =
        outputFixture(OutputFixture.TINY_TEXT)
            .view(
                limits =
                    XmlSignatureReceiptLimits(maxReceiptWork = 12, maxReceiptTextCharacters = 2),
            )
    val lists = List(8) { async { view.content() } }.awaitAll()
    for ((index, list) in lists.withIndex()) {
        val text = list.single()
        check(text is XmlCanonicalText && text.canonicalValue == "ab")
        for (prior in 0 until index) check(list !== lists[prior])
        rejectOutputListMutation(list)
    }
    check(view.content().size == 1)
}

internal suspend fun ovZeroAndOversizedWork() {
    val empty = outputFixture(OutputFixture.EMPTY)
    val issued = empty.view()
    // Isolate a query with zero work; this is not admission through an exhausted factory.
    val zero =
        XmlPayloadElement(
            empty.reads(limits = XmlSignatureReceiptLimits(maxReceiptWork = 0)),
            empty.projected,
            issued.observedLocation,
        )
    expectOutputRead(XmlSignatureReceiptRejection.WORK_LIMIT) { zero.content() }
    var elementReads = 0
    val oversized =
        object : AbstractList<CanonicalProjectedAttribute>() {
            override val size: Int = Int.MAX_VALUE

            override fun get(index: Int): CanonicalProjectedAttribute {
                elementReads++
                error(
                    "Oversized list must be rejected before element reads or capacity allocation.",
                )
            }
        }
    val hostile = empty.projected.copy(attributes = oversized)
    val bounded =
        empty.view(limits = XmlSignatureReceiptLimits(maxReceiptWork = 8), projection = hostile)
    expectOutputRead(XmlSignatureReceiptRejection.WORK_LIMIT) { bounded.attributes() }
    check(elementReads == 0)
}

internal suspend fun ovExactTextAndWorkLimits() {
    val fixture = outputFixture(OutputFixture.TINY_TEXT)
    val exact =
        fixture.view(
            limits = XmlSignatureReceiptLimits(maxReceiptTextCharacters = 2, maxReceiptWork = 12),
        )
    val value = exact.content().single()
    check(value is XmlCanonicalText && value.canonicalValue == "ab")
    val textTooSmall =
        fixture.view(limits = XmlSignatureReceiptLimits(maxReceiptTextCharacters = 1))
    expectOutputRead(XmlSignatureReceiptRejection.TEXT_LIMIT) { textTooSmall.content() }
    val workTooSmall =
        fixture.view(
            limits = XmlSignatureReceiptLimits(maxReceiptTextCharacters = 2, maxReceiptWork = 11),
        )
    expectOutputRead(XmlSignatureReceiptRejection.WORK_LIMIT) { workTooSmall.content() }
}
