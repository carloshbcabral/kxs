package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/**
 * Exact source location using zero-based child-element ordinals, ignoring text, comments and PI.
 *
 * The empty path selects the document element and requires a null parent name, meaning the document
 * parent. Every nonroot path requires an expected parent QName; null is never a wildcard.
 * Construction does not parse XML or confer authenticity on an observed source location.
 *
 * @param elementPath caller path, validated before privately copying its storage.
 * @property expectedName exact expanded name required at the selected source location.
 * @property expectedParentName required parent name, or null only for the document element.
 * @param maximumPathParts independent construction copy budget; it does not enlarge verification
 *   XML depth or selection limits, which the verification entry point must recheck.
 */
public class XmlElementLocation(
    elementPath: List<Int>,
    /** Required exact expanded name of the element at this path. */
    public val expectedName: XmlExpandedName,
    /** Required actual parent QName, or null only for the document element's document parent. */
    public val expectedParentName: XmlExpandedName?,
    maximumPathParts: Int = 64,
) {
    /** Privately copied, unmodifiable child-element path; every ordinal is nonnegative. */
    public val elementPath: List<Int>

    init {
        require(maximumPathParts >= 0) { "maximumPathParts must be non-negative." }
        require(elementPath.size <= maximumPathParts) {
            "elementPath exceeds maximumPathParts."
        }
        require(elementPath.isEmpty() == (expectedParentName == null)) {
            "Only a root path may have a null expectedParentName."
        }
        this.elementPath =
            signatureInputCopy(
                values = elementPath,
                maximumEntries = maximumPathParts,
                inputName = "elementPath",
            ) { ordinal ->
                require(ordinal >= 0) { "elementPath ordinals must be non-negative." }
            }
        require(this.elementPath.isEmpty() == (expectedParentName == null)) {
            "elementPath changed its parent relation during construction."
        }
    }
}
