package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlSignatureIdPolicy

private const val INPUT_COPY_OVERFLOW_LENGTH: Int = 3
private const val INPUT_COPY_TOTAL_READS: Int = 5

/** Reject-only test list: touching entries would invalidate the pre-copy size rejection proof. */
internal class SizeOnlyList<T>(override val size: Int) : AbstractList<T>() {
    override fun get(index: Int): T = error("Size-only list entries must not be inspected.")
}

/** Reject-only test list: even size access is forbidden when a negative cap is supplied. */
internal class UninspectableList<T> : AbstractList<T>() {
    override val size: Int
        get() = error("List must not be inspected for a negative cap.")

    override fun get(index: Int): T = error("List must not be inspected for a negative cap.")
}

/** Deliberately inconsistent iterator lengths test bounded copying without relying on casts. */
internal class ScriptedList<T>(
    private val values: List<T>,
    private val lengths: List<Int>,
    private val reportedSize: Int,
) : AbstractList<T>() {
    internal var iteratorStarts: Int = 0
        private set

    internal var returnedElements: Int = 0
        private set

    override val size: Int
        get() = reportedSize

    override fun get(index: Int): T = values[index % values.size]

    override fun iterator(): Iterator<T> {
        val length = lengths[iteratorStarts]
        iteratorStarts++
        var cursor = 0
        return object : Iterator<T> {
            override fun hasNext(): Boolean = cursor < length

            override fun next(): T {
                if (!hasNext()) {
                    throw NoSuchElementException("Iterator exhausted.")
                }
                returnedElements++
                val result = values[cursor % values.size]
                cursor++
                return result
            }
        }
    }
}

internal fun inputCopyCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC020") {
            val first =
                ScriptedList(
                    listOf(inputName()),
                    listOf(INPUT_COPY_OVERFLOW_LENGTH),
                    reportedSize = 2,
                )
            expectIllegalArgument { XmlSignatureIdPolicy(first, maximumRegistrations = 2) }
            check(first.iteratorStarts == 1 && first.returnedElements == INPUT_COPY_OVERFLOW_LENGTH)
            val second =
                ScriptedList(
                    listOf(inputName()),
                    listOf(2, INPUT_COPY_OVERFLOW_LENGTH),
                    reportedSize = 2,
                )
            expectIllegalArgument { XmlSignatureIdPolicy(second, maximumRegistrations = 2) }
            check(second.iteratorStarts == 2 && second.returnedElements == INPUT_COPY_TOTAL_READS)
        },
        ConstructorCase("IC021") {
            val validationChanged = ScriptedList(listOf(inputName()), listOf(1), reportedSize = 2)
            expectIllegalArgument {
                XmlSignatureIdPolicy(validationChanged, maximumRegistrations = 2)
            }
            check(validationChanged.iteratorStarts == 1)
            val copyChanged = ScriptedList(listOf(inputName()), listOf(2, 1), reportedSize = 2)
            expectIllegalArgument { XmlSignatureIdPolicy(copyChanged, maximumRegistrations = 2) }
            check(copyChanged.iteratorStarts == 2)
        },
    )
