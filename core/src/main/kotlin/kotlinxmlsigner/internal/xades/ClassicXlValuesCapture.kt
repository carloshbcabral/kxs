package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicXlValueRejection
import kotlinxmlsigner.XmlClassicXlValues
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.TimestampValidationDataMaterial
import kotlinxmlsigner.internal.signature.TimestampValidationDataParser
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val CLASSIC_CERTIFICATE_VALUES: String = "CertificateValues"
internal const val CLASSIC_REVOCATION_VALUES: String = "RevocationValues"

internal fun captureClassicXlValues(
    tree: ProfileSemanticTree,
    unsigned: XmlNodeKey?,
): XmlClassicXlValues {
    if (unsigned == null) return XmlClassicXlValues.Absent
    return try {
        val values = readClassicXlValues(tree, unsigned)
        values?.let { XmlClassicXlValues.Captured(it) } ?: XmlClassicXlValues.Absent
    } catch (failure: ProfileSemanticFailure) {
        val reason =
            if (failure.status == XmlXadesProfileStatus.UNSUPPORTED) {
                XmlClassicXlValueRejection.UNSUPPORTED
            } else {
                XmlClassicXlValueRejection.MALFORMED
            }
        XmlClassicXlValues.Rejected(reason, failure.code)
    } catch (failure: SignatureOperationException) {
        val reason =
            when {
                failure.reason == SignatureRejection.VALUE_LIMIT -> XmlClassicXlValueRejection.LIMIT
                failure.reason == SignatureRejection.UNSUPPORTED_PARAMETERS ->
                    XmlClassicXlValueRejection.UNSUPPORTED
                else -> XmlClassicXlValueRejection.MALFORMED
            }
        XmlClassicXlValues.Rejected(reason, failure.reason.name)
    } catch (failure: XmlReferenceException) {
        if (failure.reason != XmlReferenceRejection.SELECTION_LIMIT) throw failure
        XmlClassicXlValues.Rejected(XmlClassicXlValueRejection.LIMIT, failure.reason.name)
    }
}

private fun readClassicXlValues(
    tree: ProfileSemanticTree,
    unsigned: XmlNodeKey,
): TimestampValidationDataMaterial? {
    val container = classicSignatureProperties(tree, unsigned) ?: return null
    val sections = mutableMapOf<String, XmlNodeKey>()
    for (child in tree.children(container)) {
        tree.core.work.selectionVisit()
        val name = tree.core.snapshot.element(child).name
        val isValue =
            name.localName == CLASSIC_CERTIFICATE_VALUES ||
                name.localName == CLASSIC_REVOCATION_VALUES
        if (
            isValue &&
                (name.namespaceUri != PROFILE_NS || sections.put(name.localName, child) != null)
        ) {
            semanticReject("CLASSIC_XL_VALUE_PROPERTY_NAMESPACE_OR_CARDINALITY")
        }
    }
    return if (sections.isEmpty()) {
        null
    } else {
        TimestampValidationDataParser(tree.core)
            .readDirectValues(
                certificateValues = sections[CLASSIC_CERTIFICATE_VALUES],
                revocationValues = sections[CLASSIC_REVOCATION_VALUES],
            )
    }
}
