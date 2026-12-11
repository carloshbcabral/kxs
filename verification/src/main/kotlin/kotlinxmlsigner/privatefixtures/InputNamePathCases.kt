package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName

private const val INPUT_PRIVATE_NAMESPACE: String = "urn:private"
private const val INPUT_PAYLOAD_LOCAL: String = "payload"
private const val INPUT_PATH_OVERFLOW_PARTS: Int = 3
private const val INPUT_MUTATED_ORDINAL: Int = 9

internal fun inputNameCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC001") {
            val name =
                XmlExpandedName(
                    namespaceUri = INPUT_PRIVATE_NAMESPACE,
                    localName = INPUT_PAYLOAD_LOCAL,
                )
            check(
                name ==
                    XmlExpandedName(
                        namespaceUri = INPUT_PRIVATE_NAMESPACE,
                        localName = INPUT_PAYLOAD_LOCAL,
                    ),
            )
            check(
                name !=
                    XmlExpandedName(namespaceUri = "urn:other", localName = INPUT_PAYLOAD_LOCAL),
            )
            check(
                name !=
                    XmlExpandedName(namespaceUri = INPUT_PRIVATE_NAMESPACE, localName = "other"),
            )
        },
        ConstructorCase("IC002") {
            for (namespace in listOf("", INPUT_PRIVATE_NAMESPACE)) {
                val first =
                    XmlExpandedName(namespaceUri = namespace, localName = INPUT_PAYLOAD_LOCAL)
                val second =
                    XmlExpandedName(namespaceUri = namespace, localName = INPUT_PAYLOAD_LOCAL)
                check(first == second && first.hashCode() == second.hashCode())
            }
        },
        ConstructorCase("IC003") {
            check(
                XmlExpandedName(namespaceUri = "SECRET_NAMESPACE", localName = "SECRET_LOCAL")
                    .toString() == "XmlExpandedName",
            )
        },
        ConstructorCase("IC004") {
            expectIllegalArgument { XmlExpandedName(namespaceUri = "", localName = "") }
        },
    )

internal fun inputPathCases(): List<ConstructorCase> = inputRootPathCases() + inputOwnedPathCases()

private fun inputRootPathCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC005") {
            val root =
                XmlElementLocation(
                    elementPath = emptyList(),
                    expectedName = inputName(),
                    expectedParentName = null,
                    maximumPathParts = 0,
                )
            check(root.elementPath.isEmpty() && root.expectedParentName == null)
        },
        ConstructorCase("IC006") {
            expectIllegalArgument {
                XmlElementLocation(
                    elementPath = emptyList(),
                    expectedName = inputName(),
                    expectedParentName = inputName(),
                )
            }
        },
        ConstructorCase("IC007") {
            expectIllegalArgument {
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName = inputName(),
                    expectedParentName = null,
                )
            }
        },
    )

private fun inputOwnedPathCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC008") { negativePathOrdinals() },
        ConstructorCase("IC009") {
            val path =
                XmlElementLocation(
                    elementPath = listOf(0, 1),
                    expectedName = inputName(),
                    expectedParentName = inputName(),
                    maximumPathParts = 2,
                )
            check(path.elementPath == listOf(0, 1))
            expectIllegalArgument {
                XmlElementLocation(
                    elementPath = SizeOnlyList<Int>(INPUT_PATH_OVERFLOW_PARTS),
                    expectedName = inputName(),
                    expectedParentName = inputName(),
                    maximumPathParts = 2,
                )
            }
        },
        ConstructorCase("IC010") {
            expectIllegalArgument {
                XmlElementLocation(
                    elementPath = UninspectableList(),
                    expectedName = inputName(),
                    expectedParentName = null,
                    maximumPathParts = -1,
                )
            }
        },
        ConstructorCase("IC011") {
            val source = mutableListOf(0, 1)
            val location =
                XmlElementLocation(
                    elementPath = source,
                    expectedName = inputName(),
                    expectedParentName = inputName(),
                )
            source[0] = INPUT_MUTATED_ORDINAL
            source.clear()
            check(location.elementPath == listOf(0, 1))
            requireUnmodifiable(location.elementPath)
        },
    )

private fun negativePathOrdinals(): Unit {
    for (negative in listOf(-1, Int.MIN_VALUE)) {
        for (position in 0..2) {
            val values = MutableList(INPUT_PATH_OVERFLOW_PARTS) { 0 }
            values[position] = negative
            val tracked =
                ScriptedList(
                    values,
                    listOf(INPUT_PATH_OVERFLOW_PARTS),
                    reportedSize = INPUT_PATH_OVERFLOW_PARTS,
                )
            expectIllegalArgument {
                XmlElementLocation(
                    elementPath = tracked,
                    expectedName = inputName(),
                    expectedParentName = inputName(),
                    maximumPathParts = INPUT_PATH_OVERFLOW_PARTS,
                )
            }
            check(tracked.iteratorStarts == 1)
            check(tracked.returnedElements == position + 1)
        }
    }
}

internal fun inputName(): XmlExpandedName =
    XmlExpandedName(namespaceUri = "urn:input-probe", localName = INPUT_PAYLOAD_LOCAL)

internal fun inputRoot(): XmlElementLocation =
    XmlElementLocation(
        elementPath = emptyList(),
        expectedName = inputName(),
        expectedParentName = null,
    )
