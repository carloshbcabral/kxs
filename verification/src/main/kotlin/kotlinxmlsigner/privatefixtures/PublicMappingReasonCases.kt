package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureRejection

internal fun mappingSignatureFirst(): List<MappingCase> =
    listOf(
        signatureCase(
            id = "MP001",
            input = SignatureRejection.STRUCTURE,
            expected = XmlSignatureRejection.STRUCTURE,
        ),
        signatureCase(
            id = "MP002",
            input = SignatureRejection.SIGNATURE_SELECTION,
            expected = XmlSignatureRejection.SIGNATURE_SELECTION,
        ),
        signatureCase(
            id = "MP003",
            input = SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
            expected = XmlSignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
        ),
        signatureCase(
            id = "MP004",
            input = SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM,
            expected = XmlSignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM,
        ),
        signatureCase(
            id = "MP005",
            input = SignatureRejection.UNSUPPORTED_CANONICALIZATION,
            expected = XmlSignatureRejection.UNSUPPORTED_CANONICALIZATION,
        ),
        signatureCase(
            id = "MP006",
            input = SignatureRejection.UNSUPPORTED_TRANSFORM,
            expected = XmlSignatureRejection.UNSUPPORTED_TRANSFORM,
        ),
        signatureCase(
            id = "MP007",
            input = SignatureRejection.UNSUPPORTED_PARAMETERS,
            expected = XmlSignatureRejection.UNSUPPORTED_PARAMETERS,
        ),
        signatureCase(
            id = "MP008",
            input = SignatureRejection.UNSUPPORTED_MANIFEST,
            expected = XmlSignatureRejection.UNSUPPORTED_MANIFEST,
        ),
    )

internal fun mappingSignatureSecond(): List<MappingCase> =
    listOf(
        signatureCase(
            id = "MP009",
            input = SignatureRejection.MALFORMED_VALUE,
            expected = XmlSignatureRejection.MALFORMED_VALUE,
        ),
        signatureCase(
            id = "MP010",
            input = SignatureRejection.DIGEST_ENCODING,
            expected = XmlSignatureRejection.DIGEST_ENCODING,
        ),
        signatureCase(
            id = "MP011",
            input = SignatureRejection.SIGNATURE_ENCODING,
            expected = XmlSignatureRejection.SIGNATURE_ENCODING,
        ),
        signatureCase(
            id = "MP012",
            input = SignatureRejection.VALUE_LIMIT,
            expected = XmlSignatureRejection.VALUE_LIMIT,
        ),
        signatureCase(
            id = "MP013",
            input = SignatureRejection.REFERENCE_COUNT_LIMIT,
            expected = XmlSignatureRejection.REFERENCE_COUNT_LIMIT,
        ),
        signatureCase(
            id = "MP014",
            input = SignatureRejection.TRANSFORM_COUNT_LIMIT,
            expected = XmlSignatureRejection.TRANSFORM_COUNT_LIMIT,
        ),
        signatureCase(
            id = "MP015",
            input = SignatureRejection.SIGNED_INFO_LIMIT,
            expected = XmlSignatureRejection.SIGNED_INFO_LIMIT,
        ),
        signatureCase(
            id = "MP016",
            input = SignatureRejection.REFERENCE_BYTES_LIMIT,
            expected = XmlSignatureRejection.REFERENCE_BYTES_LIMIT,
        ),
    )

internal fun mappingSignatureThird(): List<MappingCase> =
    listOf(
        signatureCase(
            id = "MP017",
            input = SignatureRejection.CANONICAL_BYTES_LIMIT,
            expected = XmlSignatureRejection.CANONICAL_BYTES_LIMIT,
        ),
        signatureCase(
            id = "MP018",
            input = SignatureRejection.KEY_TYPE,
            expected = XmlSignatureRejection.KEY_TYPE,
        ),
        signatureCase(
            id = "MP019",
            input = SignatureRejection.KEY_SIZE,
            expected = XmlSignatureRejection.KEY_SIZE,
        ),
        signatureCase(
            id = "MP020",
            input = SignatureRejection.SIGNATURE_WIDTH,
            expected = XmlSignatureRejection.SIGNATURE_WIDTH,
        ),
        signatureCase(
            id = "MP021",
            input = SignatureRejection.SIGNATURE_PROCESSING_FAILURE,
            expected = XmlSignatureRejection.SIGNATURE_PROCESSING_FAILURE,
        ),
        signatureCase(
            id = "MP022",
            input = SignatureRejection.ALGORITHM_UNAVAILABLE,
            expected = XmlSignatureRejection.ALGORITHM_UNAVAILABLE,
        ),
        signatureCase(
            id = "MP023",
            input = SignatureRejection.KEY_UNUSABLE,
            expected = XmlSignatureRejection.KEY_UNUSABLE,
        ),
        signatureCase(
            id = "MP024",
            input = SignatureRejection.PROVIDER_FAILURE,
            expected = XmlSignatureRejection.PROVIDER_FAILURE,
        ),
    )

internal fun mappingReferenceReasons(): List<MappingCase> =
    mappingReferenceFirst() + mappingReferenceSecond()

private fun mappingReferenceFirst(): List<MappingCase> =
    listOf(
        referenceFailureCase(
            id = "MP025",
            input = XmlReferenceRejection.INVALID_ID,
            expected = XmlSignatureReferenceRejection.INVALID_ID,
        ),
        referenceFailureCase(
            id = "MP026",
            input = XmlReferenceRejection.DUPLICATE_ID,
            expected = XmlSignatureReferenceRejection.DUPLICATE_ID,
        ),
        referenceFailureCase(
            id = "MP027",
            input = XmlReferenceRejection.INVALID_ID_POLICY,
            expected = XmlSignatureReferenceRejection.INVALID_ID_POLICY,
        ),
        referenceFailureCase(
            id = "MP028",
            input = XmlReferenceRejection.ID_LIMIT,
            expected = XmlSignatureReferenceRejection.ID_LIMIT,
        ),
        referenceFailureCase(
            id = "MP029",
            input = XmlReferenceRejection.REFERENCE_LIMIT,
            expected = XmlSignatureReferenceRejection.REFERENCE_LIMIT,
        ),
        referenceFailureCase(
            id = "MP030",
            input = XmlReferenceRejection.SELECTION_LIMIT,
            expected = XmlSignatureReferenceRejection.SELECTION_LIMIT,
        ),
        referenceFailureCase(
            id = "MP031",
            input = XmlReferenceRejection.FOREIGN_SNAPSHOT,
            expected = XmlSignatureReferenceRejection.FOREIGN_SNAPSHOT,
        ),
    )

private fun mappingReferenceSecond(): List<MappingCase> =
    listOf(
        referenceFailureCase(
            id = "MP032",
            input = XmlReferenceRejection.INVALID_KEY,
            expected = XmlSignatureReferenceRejection.INVALID_KEY,
        ),
        referenceFailureCase(
            id = "MP033",
            input = XmlReferenceRejection.MALFORMED_REFERENCE,
            expected = XmlSignatureReferenceRejection.MALFORMED_REFERENCE,
        ),
        referenceFailureCase(
            id = "MP034",
            input = XmlReferenceRejection.UNSUPPORTED_REFERENCE,
            expected = XmlSignatureReferenceRejection.UNSUPPORTED_REFERENCE,
        ),
        referenceFailureCase(
            id = "MP035",
            input = XmlReferenceRejection.UNRESOLVED_REFERENCE,
            expected = XmlSignatureReferenceRejection.UNRESOLVED_REFERENCE,
        ),
        referenceFailureCase(
            id = "MP036",
            input = XmlReferenceRejection.MISSING_REFERENCE_CONTEXT,
            expected = XmlSignatureReferenceRejection.MISSING_REFERENCE_CONTEXT,
        ),
        referenceFailureCase(
            id = "MP037",
            input = XmlReferenceRejection.LOCATION_MISMATCH,
            expected = XmlSignatureReferenceRejection.LOCATION_MISMATCH,
        ),
        referenceFailureCase(
            id = "MP038",
            input = XmlReferenceRejection.INVALID_TRANSFORM_CONTEXT,
            expected = XmlSignatureReferenceRejection.INVALID_TRANSFORM_CONTEXT,
        ),
    )

internal fun mappingReceiptReasons(): List<MappingCase> =
    listOf(
        receiptCase(
            id = "MP039",
            input = CanonicalProjectionRejection.EVENT_LIMIT,
            expected = XmlSignatureReceiptRejection.EVENT_LIMIT,
        ),
        receiptCase(
            id = "MP040",
            input = CanonicalProjectionRejection.TEXT_LIMIT,
            expected = XmlSignatureReceiptRejection.TEXT_LIMIT,
        ),
        receiptCase(
            id = "MP041",
            input = CanonicalProjectionRejection.WORK_LIMIT,
            expected = XmlSignatureReceiptRejection.WORK_LIMIT,
        ),
        receiptCase(
            id = "MP042",
            input = CanonicalProjectionRejection.INVALID_TRACE,
            expected = XmlSignatureReceiptRejection.INVALID_TRACE,
        ),
    )

internal fun mappingStates(): List<MappingCase> =
    listOf(
        stateCase(
            id = "MP043",
            input = SignatureCheckState.VALID,
            expected = XmlSignatureCheckState.VALID,
        ),
        stateCase(
            id = "MP044",
            input = SignatureCheckState.INVALID,
            expected = XmlSignatureCheckState.INVALID,
        ),
        stateCase(
            id = "MP045",
            input = SignatureCheckState.NOT_EVALUATED,
            expected = XmlSignatureCheckState.NOT_EVALUATED,
        ),
    )

internal fun mappingXmlFirst(): List<MappingCase> =
    listOf(
        xmlCase(
            id = "MP046",
            input = XmlRejection.MALFORMED_XML,
            expected = XmlRejection.MALFORMED_XML,
        ),
        xmlCase(
            id = "MP047",
            input = XmlRejection.UNSUPPORTED_XML_VERSION,
            expected = XmlRejection.UNSUPPORTED_XML_VERSION,
        ),
        xmlCase(
            id = "MP048",
            input = XmlRejection.UNSUPPORTED_XML_NAME,
            expected = XmlRejection.UNSUPPORTED_XML_NAME,
        ),
        xmlCase(
            id = "MP049",
            input = XmlRejection.DTD_FORBIDDEN,
            expected = XmlRejection.DTD_FORBIDDEN,
        ),
        xmlCase(
            id = "MP050",
            input = XmlRejection.UNRESOLVED_ENTITY,
            expected = XmlRejection.UNRESOLVED_ENTITY,
        ),
        xmlCase(
            id = "MP051",
            input = XmlRejection.INVALID_NAMESPACE,
            expected = XmlRejection.INVALID_NAMESPACE,
        ),
        xmlCase(
            id = "MP052",
            input = XmlRejection.DUPLICATE_ATTRIBUTE,
            expected = XmlRejection.DUPLICATE_ATTRIBUTE,
        ),
        xmlCase(
            id = "MP053",
            input = XmlRejection.INPUT_LIMIT,
            expected = XmlRejection.INPUT_LIMIT,
        ),
        xmlCase(
            id = "MP054",
            input = XmlRejection.DEPTH_LIMIT,
            expected = XmlRejection.DEPTH_LIMIT,
        ),
    )

internal fun mappingXmlSecond(): List<MappingCase> =
    listOf(
        xmlCase(id = "MP055", input = XmlRejection.NODE_LIMIT, expected = XmlRejection.NODE_LIMIT),
        xmlCase(
            id = "MP056",
            input = XmlRejection.ATTRIBUTE_LIMIT,
            expected = XmlRejection.ATTRIBUTE_LIMIT,
        ),
        xmlCase(
            id = "MP057",
            input = XmlRejection.NAMESPACE_LIMIT,
            expected = XmlRejection.NAMESPACE_LIMIT,
        ),
        xmlCase(id = "MP058", input = XmlRejection.TEXT_LIMIT, expected = XmlRejection.TEXT_LIMIT),
        xmlCase(
            id = "MP059",
            input = XmlRejection.OUTPUT_LIMIT,
            expected = XmlRejection.OUTPUT_LIMIT,
        ),
        xmlCase(
            id = "MP060",
            input = XmlRejection.INVALID_CHARACTER,
            expected = XmlRejection.INVALID_CHARACTER,
        ),
        xmlCase(
            id = "MP061",
            input = XmlRejection.INVALID_ELEMENT_PATH,
            expected = XmlRejection.INVALID_ELEMENT_PATH,
        ),
        xmlCase(
            id = "MP062",
            input = XmlRejection.ELEMENT_NOT_FOUND,
            expected = XmlRejection.ELEMENT_NOT_FOUND,
        ),
    )
