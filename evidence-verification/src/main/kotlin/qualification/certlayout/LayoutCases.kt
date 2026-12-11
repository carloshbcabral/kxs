package qualification.certlayout

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.evidence.timestamp.response.CertificateLayoutException
import kotlinxmlsigner.evidence.timestamp.response.CertificateLayoutFault
import kotlinxmlsigner.evidence.timestamp.response.ResponseCertificateLayout
import qualification.evidence.EvidenceObservations

private const val PUBLIC_KEY_INDEX = 5
private const val TBS_FIELDS = 6
private const val EXPLICIT_V2 = "a003020101"
private const val EXPLICIT_V3 = "a003020102"
private const val ISSUER_UNIQUE_ID = "810100"
private const val SUBJECT_UNIQUE_ID = "820100"
private const val EXTENSIONS = "a30430023000"

internal fun EvidenceObservations.verifyCertificateLayout(der: ByteArray) {
    val certificate = Asn1Element.parse(der) as Asn1Sequence
    val tbs = (certificate.children.first() as Asn1Sequence).children
    val required = tbs.drop(1).take(TBS_FIELDS)
    observed("L01-existing-version-three") { selectsKey(tbs, required) }
    observed("L02-implicit-version-one") { selectsKey(required, required) }
    observed("L03-version-two-with-unique-ids") {
        selectsKey(
            listOf(element(EXPLICIT_V2)) +
                required +
                listOf(element(ISSUER_UNIQUE_ID), element(SUBJECT_UNIQUE_ID)),
            required,
        )
    }
    observed("L04-version-three-with-extensions") {
        selectsKey(listOf(element(EXPLICIT_V3)) + required + element(EXTENSIONS), required)
    }
    verifyVersion(required)
    verifyFieldShapes(required)
    verifyOptionalFields(required)
}

private fun EvidenceObservations.verifyVersion(required: List<Asn1Element>) {
    observed("L05-empty-tbs") {
        rejects(CertificateLayoutFault.MISSING_REQUIRED_FIELDS, emptyList())
    }
    observed("L06-primitive-version") {
        rejects(CertificateLayoutFault.VERSION_WRAPPER, listOf(element("800102")) + required)
    }
    observed("L07-empty-version") {
        rejects(CertificateLayoutFault.VERSION_WRAPPER, listOf(element("a000")) + required)
    }
    observed("L08-noninteger-version") {
        rejects(CertificateLayoutFault.VERSION_WRAPPER, listOf(element("a0020500")) + required)
    }
    observed("L09-version-out-of-range") {
        rejects(CertificateLayoutFault.VERSION_VALUE, listOf(element("a003020103")) + required)
    }
    observed("L10-explicit-version-one") {
        rejects(CertificateLayoutFault.EXPLICIT_DEFAULT, listOf(element("a003020100")) + required)
    }
}

private fun EvidenceObservations.verifyFieldShapes(required: List<Asn1Element>) {
    observed("L11-truncated-required-fields") {
        rejects(CertificateLayoutFault.MISSING_REQUIRED_FIELDS, required.dropLast(1))
    }
    observed("L12-serial-number-tag") {
        rejects(
            CertificateLayoutFault.REQUIRED_FIELD_TAG,
            listOf(element("0500")) + required.drop(1),
        )
    }
    observed("L13-public-key-tag") {
        rejects(CertificateLayoutFault.REQUIRED_FIELD_TAG, required.dropLast(1) + element("0500"))
    }
    observed("L14-optional-field-with-universal-tag") {
        rejects(
            CertificateLayoutFault.OPTIONAL_LAYOUT,
            listOf(element(EXPLICIT_V3)) + required + element("0500"),
        )
    }
    observed("L15-optional-field-number-out-of-range") {
        rejects(
            CertificateLayoutFault.OPTIONAL_LAYOUT,
            listOf(element(EXPLICIT_V3)) + required + element("840100"),
        )
    }
}

private fun EvidenceObservations.verifyOptionalFields(required: List<Asn1Element>) {
    val v2 = listOf(element(EXPLICIT_V2)) + required
    val v3 = listOf(element(EXPLICIT_V3)) + required
    observed("L16-repeated-unique-id") {
        rejects(
            CertificateLayoutFault.OPTIONAL_LAYOUT,
            v2 + listOf(element(ISSUER_UNIQUE_ID), element(ISSUER_UNIQUE_ID)),
        )
    }
    observed("L17-unique-id-under-version-one") {
        rejects(CertificateLayoutFault.OPTIONAL_VERSION, required + element(ISSUER_UNIQUE_ID))
    }
    observed("L18-extensions-under-version-two") {
        rejects(CertificateLayoutFault.OPTIONAL_VERSION, v2 + element(EXTENSIONS))
    }
    observed("L19-constructed-unique-id") {
        rejects(CertificateLayoutFault.OPTIONAL_LAYOUT, v3 + element("a100"))
    }
    observed("L20-empty-extensions-wrapper") {
        rejects(CertificateLayoutFault.OPTIONAL_LAYOUT, v3 + element("a300"))
    }
    observed("L21-extensions-with-wrong-child-tag") {
        rejects(CertificateLayoutFault.OPTIONAL_LAYOUT, v3 + element("a3020500"))
    }
    observed("L22-empty-extensions-sequence") {
        rejects(CertificateLayoutFault.EMPTY_EXTENSIONS, v3 + element("a3023000"))
    }
}

private fun selectsKey(fields: List<Asn1Element>, required: List<Asn1Element>) {
    check(ResponseCertificateLayout.subjectPublicKeyInfo(fields) {} === required[PUBLIC_KEY_INDEX])
}

private fun rejects(expected: CertificateLayoutFault, fields: List<Asn1Element>) {
    val failure = runCatching {
        ResponseCertificateLayout.subjectPublicKeyInfo(fields) {}
    }
        .exceptionOrNull()
    check(failure is CertificateLayoutException && failure.fault == expected)
}

private fun element(wire: String): Asn1Element = Asn1Element.parse(wire.hexToByteArray())
