package kotlinxmlsigner

import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/**
 * Explicit ID expanded names and automatic xml:id processing, without spelling/schema guesses.
 *
 * Registration order and duplicates are retained. Existing bounded worker-side ID policy performs
 * XML-name/value validation and the existing xml:id normalization rules.
 *
 * @param registrations exact caller-selected ID attribute expanded names, privately copied.
 * @property isXmlIdProcessing whether automatic xml:id processing is enabled.
 * @param maximumRegistrations independent construction copy budget; verification must still check
 *   its own registry quota before using this policy.
 */
public class XmlSignatureIdPolicy(
    registrations: List<XmlExpandedName> = emptyList(),
    /** Enables the existing automatic xml:id behavior; it does not enable other ID spellings. */
    public val isXmlIdProcessing: Boolean = true,
    maximumRegistrations: Int = 128,
) {
    /**
     * Unmodifiable owned registration list; its immutable expanded-name values retain exact data.
     */
    public val registrations: List<XmlExpandedName> =
        signatureInputCopy(
            values = registrations,
            maximumEntries = maximumRegistrations,
            inputName = "registrations",
            validate = {},
        )
}
