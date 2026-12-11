package kotlinxmlsigner.qualification.xades

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureTimestampInput
import kotlinxmlsigner.XmlSignatureTimestampVerification
import kotlinxmlsigner.XmlSignatureVerifier

internal fun main(arguments: Array<String>): Unit = runBlocking {
    val fixture = ValidationDataFixture(arguments)
    val probe = PublicValidationDataProbe(fixture)
    probe.checkCaptureAndCompatibility()
    probe.checkAdjacencyAndAdmission()
    probe.checkLimits()
    probe.checkSignatureData()
    probe.checkDirectValues()
}

private class PublicValidationDataProbe(private val fixture: ValidationDataFixture) {
    private val verifier =
        XmlSignatureVerifier(
            xmlLimits = XmlLimits(maxInputBytes = 2_097_152, maxTextCharacters = 2_097_152),
        )
    private val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
    private val payload =
        XmlPayloadRequirement(
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName =
                    XmlExpandedName(
                        namespaceUri = SIGNATURE_FIXTURE_NAMESPACE,
                        localName = "Payload",
                    ),
                expectedParentName =
                    XmlExpandedName(
                        namespaceUri = SIGNATURE_FIXTURE_NAMESPACE,
                        localName = "Envelope",
                    ),
            ),
        )

    suspend fun checkCaptureAndCompatibility(): Unit {
        val before = requireAdmitted(verifyOld(fixture.xml)).single()
        check(before.validationData == null)
        checkContent(actual = before.copyTokens(), expected = listOf(fixture.cms))
        val absent = requireAdmitted(verify(fixture.xml)).single()
        check(absent.validationData == null)
        check(absent.copyCanonicalInput().contentEquals(before.copyCanonicalInput()))
        System.out.println("VALIDATION_DATA_ABSENCE_PRESERVES_ORIGINAL_TIMESTAMP_INPUT")

        val property =
            validationData(
                certificates = fixture.directCertificates,
                crls = fixture.directCrls,
                ocsp = fixture.ocsp,
            )
        val expanded = fixture.afterStamp("<!-- sibling separator -->\n$property")
        val input = requireAdmitted(verify(expanded)).single()
        val data = checkNotNull(input.validationData)
        checkContent(actual = input.copyTokens(), expected = listOf(fixture.cms))
        check(input.copyCanonicalInput().contentEquals(before.copyCanonicalInput()))
        checkContent(actual = data.copyCertificates(), expected = fixture.directCertificates)
        checkContent(actual = data.copyCrls(), expected = fixture.directCrls)
        checkContent(actual = data.copyOcspResponses(), expected = listOf(fixture.ocsp))
        System.out.println("VALIDATION_DATA_PRESERVES_SIGNED_XML_AND_CAPTURES_GENUINE_BYTES")

        data.copyCertificates().first().fill(0)
        data.copyCrls().first().fill(0)
        data.copyOcspResponses().single().fill(0)
        checkContent(actual = data.copyCertificates(), expected = fixture.directCertificates)
        checkContent(actual = data.copyCrls(), expected = fixture.directCrls)
        checkContent(actual = data.copyOcspResponses(), expected = listOf(fixture.ocsp))
        System.out.println("VALIDATION_DATA_ARRAYS_ARE_DETACHED")

        val malformed = fixture.afterStamp(validationContainer("<xades:CRLValues/>"))
        val oldInput = requireAdmitted(verifyOld(malformed)).single()
        check(oldInput.validationData == null)
        checkContent(actual = oldInput.copyTokens(), expected = listOf(fixture.cms))
        requireRejection(verify(malformed), XmlSignatureRejection.STRUCTURE)
        System.out.println("VALIDATION_DATA_OLD_ENTRY_REMAINS_COMPATIBLE")
    }

    suspend fun checkAdjacencyAndAdmission(): Unit {
        val correctHint =
            validationData(crls = listOf(fixture.leafCrl), uri = "#signature-timestamp-1")
        val separated = fixture.afterStamp("<xades:CertificateValues/>$correctHint")
        val nonAdjacent = requireAdmitted(verify(separated)).single()
        check(nonAdjacent.validationData == null)
        System.out.println("VALIDATION_DATA_URI_DOES_NOT_FIND_NON_ADJACENT_CONTAINER")

        val first =
            validationData(
                certificates = listOf(fixture.tsa),
                crls = listOf(fixture.leafCrl),
                uri = "#signature-timestamp-2",
            )
        val second =
            validationData(certificates = listOf(fixture.issuer), crls = listOf(fixture.issuerCrl))
        val two = requireAdmitted(verify(fixture.afterStamp(first + fixture.secondStamp + second)))
        check(two.size == 2)
        checkContent(actual = two[0].copyTokens(), expected = listOf(fixture.cms))
        checkContent(actual = two[1].copyTokens(), expected = listOf(fixture.cms))
        val firstData = checkNotNull(two[0].validationData)
        val secondData = checkNotNull(two[1].validationData)
        checkContent(actual = firstData.copyCertificates(), expected = listOf(fixture.tsa))
        checkContent(actual = firstData.copyCrls(), expected = listOf(fixture.leafCrl))
        checkContent(actual = secondData.copyCertificates(), expected = listOf(fixture.issuer))
        checkContent(actual = secondData.copyCrls(), expected = listOf(fixture.issuerCrl))
        System.out.println("VALIDATION_DATA_CONFLICTING_HINT_RETAINS_TWO_LOCAL_ASSOCIATIONS")

        val foreign =
            first.replace(
                oldValue = VALIDATION_NAMESPACE,
                newValue = "urn:kotlinxmlsigner:unsupported",
            )
        val wrongNamespace = requireAdmitted(verify(fixture.afterStamp(foreign))).single()
        check(wrongNamespace.validationData == null)
        System.out.println("VALIDATION_DATA_REQUIRES_EXACT_CONTAINER_NAMESPACE")

        val edited =
            fixture
                .afterStamp(first)
                .replace(oldValue = "Synthetic signing data", newValue = "Changed signing data")
        val result = verify(edited)
        val checked = result.verification as XmlSignatureChecked
        check(checked.integrity == XmlSignatureCheckState.INVALID)
        check(checked.payload == null && result.timestampInputs.isEmpty())
        System.out.println("VALIDATION_DATA_REQUIRES_ORIGINAL_PAYLOAD_ADMISSION")
    }

    suspend fun checkLimits(): Unit {
        val largestCertificate = ByteArray(16_384) { 1 }
        val atLimit = validationData(certificates = listOf(largestCertificate))
        val input = requireAdmitted(verify(fixture.afterStamp(atLimit))).single()
        checkContent(
            actual = checkNotNull(input.validationData).copyCertificates(),
            expected = listOf(largestCertificate),
        )
        val overLimit = validationData(certificates = listOf(largestCertificate + 1.toByte()))
        requireRejection(verify(fixture.afterStamp(overLimit)), XmlSignatureRejection.VALUE_LIMIT)
        System.out.println("VALIDATION_DATA_ENFORCES_INDIVIDUAL_DECODED_LIMIT")

        val repeated = List(16) { byteArrayOf(1) }
        val first = validationData(certificates = repeated)
        val second = validationData(certificates = repeated + listOf(byteArrayOf(2)))
        requireRejection(
            verify(fixture.afterStamp(first + fixture.secondStamp + second)),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("VALIDATION_DATA_ENFORCES_SHARED_OBJECT_LIMIT")

        val fullCrl = ByteArray(131_072) { 1 }
        val large = validationData(crls = listOf(fullCrl, fullCrl))
        val oneTooMany = validationData(crls = listOf(fullCrl, fullCrl, byteArrayOf(1)))
        requireRejection(
            verify(fixture.afterStamp(large + fixture.secondStamp + oneTooMany)),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("VALIDATION_DATA_ENFORCES_SHARED_DECODED_LIMIT")

        val longLexical = "AQ==" + " ".repeat(249_996)
        val lexicalLeaf = "<xades:EncapsulatedCRLValue>$longLexical</xades:EncapsulatedCRLValue>"
        val lexicalTail =
            "<xades:EncapsulatedCRLValue>AQ==" +
                " ".repeat(49_996) +
                "</xades:EncapsulatedCRLValue>"
        val before = crlProperty(lexicalLeaf.repeat(2))
        val after = crlProperty(lexicalLeaf.repeat(2) + lexicalTail)
        requireRejection(
            verify(fixture.afterStamp(before + fixture.secondStamp + after)),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("VALIDATION_DATA_ENFORCES_SHARED_LEXICAL_LIMIT")
    }

    suspend fun checkSignatureData() {
        val local = validationData(certificates = listOf(fixture.tsa))
        val signature = signatureContainer(validationData(crls = listOf(fixture.leafCrl)))
        val second = signatureContainer(validationData(certificates = listOf(fixture.issuer)))
        val combined = fixture.afterStamp(local + signature + second)
        val result = verifyAll(combined)
        val timestamp = requireAdmitted(result).single()
        checkContent(
            actual = checkNotNull(timestamp.validationData).copyCertificates(),
            expected = listOf(fixture.tsa),
        )
        check(result.signatureValidationData.size == 2)
        val candidates = result.signatureValidationData
        checkContent(actual = candidates[0].copyCrls(), expected = listOf(fixture.leafCrl))
        checkContent(actual = candidates[1].copyCertificates(), expected = listOf(fixture.issuer))
        candidates[0].copyCrls().single().fill(0)
        checkContent(actual = candidates[0].copyCrls(), expected = listOf(fixture.leafCrl))
        check(verify(combined).signatureValidationData.isEmpty())
        System.out.println("SIGNATURE_CANDIDATES_ARE_ORDERED_SEPARATE_AND_DETACHED")

        val invalidUri = signatureContainer(validationData(uri = "#signature-timestamp-1"))
        requireRejection(verifyAll(fixture.afterStamp(invalidUri)), XmlSignatureRejection.STRUCTURE)
        check(verify(fixture.afterStamp(invalidUri)).signatureValidationData.isEmpty())
        System.out.println("SIGNATURE_CANDIDATES_DO_NOT_ACCEPT_URI")

        val foreign =
            signature.replace(
                oldValue = VALIDATION_NAMESPACE,
                newValue = "urn:kotlinxmlsigner:unused",
            )
        val isolated = verifyAll(fixture.afterStamp(foreign))
        requireAdmitted(isolated)
        check(isolated.signatureValidationData.isEmpty())
        System.out.println("SIGNATURE_CANDIDATES_REQUIRE_EXACT_NAMESPACE")

        val firstLarge = validationData(certificates = List(16) { fixture.tsa })
        val secondLarge =
            signatureContainer(validationData(certificates = List(17) { fixture.issuer }))
        requireRejection(
            verifyAll(fixture.afterStamp(firstLarge + secondLarge)),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("SIGNATURE_AND_TIMESTAMP_CANDIDATES_SHARE_OBJECT_BUDGET")

        val empty = signatureContainer(validationContainer(""))
        requireRejection(
            verifyAll(fixture.afterStamp(empty.repeat(EXCESS_CONTAINERS))),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("SIGNATURE_CANDIDATE_CONTAINER_COUNT_IS_BOUNDED")
        val stamp =
            Regex("""<xades:SignatureTimeStamp\b[^>]*>[\s\S]*?</xades:SignatureTimeStamp>""")
        check(stamp.findAll(fixture.xml).count() == 1)
        val signatureOnly = verifyAll(fixture.xml.replace(regex = stamp, replacement = second))
        check(requireAdmitted(signatureOnly).isEmpty())
        checkContent(
            actual = signatureOnly.signatureValidationData.single().copyCertificates(),
            expected = listOf(fixture.issuer),
        )
        System.out.println("SIGNATURE_CANDIDATES_CAN_BE_CAPTURED_WITHOUT_A_TIMESTAMP")
    }

    private suspend fun verifyAll(xml: String): XmlSignatureTimestampVerification =
        verifier.verifyWithValidationData(
            xml = xml,
            key = fixture.key,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )

    suspend fun checkDirectValues() {
        val certificates =
            values(
                container = CERTIFICATE_VALUES,
                element = CERTIFICATE_ELEMENT,
                bytes = listOf(fixture.issuer),
            )
        val revocations = directChildren(validationData(crls = listOf(fixture.issuerCrl)))
        val local = validationData(certificates = listOf(fixture.tsa))
        val any = signatureContainer(validationData(crls = listOf(fixture.leafCrl)))
        val combined = fixture.afterStamp(local + any + certificates + revocations)
        val admitted = verifyValues(combined)
        checkContent(
            actual =
                checkNotNull(requireAdmitted(admitted).single().validationData).copyCertificates(),
            expected = listOf(fixture.tsa),
        )
        checkContent(
            actual = admitted.signatureValidationData.single().copyCrls(),
            expected = listOf(fixture.leafCrl),
        )
        val values = checkNotNull(admitted.directValidationData)
        checkContent(actual = values.copyCertificates(), expected = listOf(fixture.issuer))
        checkContent(actual = values.copyCrls(), expected = listOf(fixture.issuerCrl))
        values.copyCertificates().single().fill(0)
        checkContent(actual = values.copyCertificates(), expected = listOf(fixture.issuer))
        check(verifyAll(combined).directValidationData == null)
        System.out.println("DIRECT_VALUES_REMAIN_DISTINCT_AND_DETACHED")

        val onlyCertificates = verifyValues(fixture.afterStamp(certificates))
        requireAdmitted(onlyCertificates)
        val certificateValues = checkNotNull(onlyCertificates.directValidationData)
        checkContent(
            actual = certificateValues.copyCertificates(),
            expected = listOf(fixture.issuer),
        )
        check(certificateValues.copyCrls().isEmpty())
        System.out.println("DIRECT_CERTIFICATE_VALUES_CAN_APPEAR_ALONE")

        val onlyRevocation = verifyValues(fixture.afterStamp(revocations))
        requireAdmitted(onlyRevocation)
        val revocationValues = checkNotNull(onlyRevocation.directValidationData)
        checkContent(actual = revocationValues.copyCrls(), expected = listOf(fixture.issuerCrl))
        check(revocationValues.copyCertificates().isEmpty())
        System.out.println("DIRECT_REVOCATION_VALUES_CAN_APPEAR_ALONE")
        checkDirectValueBoundaries(certificates, revocations, any)
    }

    private suspend fun checkDirectValueBoundaries(
        certificates: String,
        revocations: String,
        any: String,
    ) {
        requireRejection(
            verifyValues(fixture.afterStamp(certificates + certificates)),
            XmlSignatureRejection.STRUCTURE,
        )
        requireRejection(
            verifyValues(fixture.afterStamp(revocations + revocations)),
            XmlSignatureRejection.STRUCTURE,
        )
        System.out.println("DUPLICATE_DIRECT_EVIDENCE_PROPERTIES_ARE_REJECTED")

        val wrong =
            certificates
                .replace(
                    oldValue = "xades:CertificateValues",
                    newValue = "foreign:CertificateValues",
                )
                .replace(
                    oldValue = "<foreign:CertificateValues>",
                    newValue =
                        "<foreign:CertificateValues xmlns:foreign=\"urn:kotlinxmlsigner:unused\">",
                )
        val nested = verifyValues(fixture.afterStamp(any + wrong))
        requireAdmitted(nested)
        check(nested.directValidationData == null && nested.signatureValidationData.size == 1)
        System.out.println("FOREIGN_OR_NESTED_ELEMENTS_ARE_NOT_DIRECT_VALUES")

        val sixteen = validationData(certificates = List(16) { fixture.tsa })
        val seventeen =
            values(
                container = CERTIFICATE_VALUES,
                element = CERTIFICATE_ELEMENT,
                bytes = List(17) { fixture.issuer },
            )
        requireRejection(
            verifyValues(fixture.afterStamp(sixteen + seventeen)),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        System.out.println("DIRECT_VALUES_SHARE_THE_TIMESTAMP_OBJECT_BUDGET")
    }

    private suspend fun verifyValues(xml: String): XmlSignatureTimestampVerification =
        verifier.verifyWithEvidenceValues(
            xml = xml,
            key = fixture.key,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )

    private suspend fun verify(xml: String): XmlSignatureTimestampVerification =
        verifier.verifyWithTimestampData(
            xml = xml,
            key = fixture.key,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )

    private suspend fun verifyOld(xml: String): XmlSignatureTimestampVerification =
        verifier.verifyWithTimestampInputs(
            xml = xml,
            key = fixture.key,
            requiredPayload = payload,
            idPolicy = idPolicy,
        )
}

private class ValidationDataFixture(arguments: Array<String>) {
    init {
        require(arguments.size == MATERIAL_FIXTURE_COUNT)
    }

    val xml: String = bytes(arguments[0]).toString(Charsets.UTF_8)
    val key: PublicKey =
        KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(bytes(arguments[1])))
    val tsa: ByteArray = bytes(arguments[2])
    val issuer: ByteArray = bytes(arguments[3])
    val ocsp: ByteArray = bytes(arguments[4])
    val cms: ByteArray = bytes(arguments[5])
    val leafCrl: ByteArray = bytes(arguments[6])
    val issuerCrl: ByteArray = bytes(arguments[7])
    val directCertificates: List<ByteArray> = listOf(tsa, issuer)
    val directCrls: List<ByteArray> = listOf(leafCrl, issuerCrl)
    val secondStamp: String =
        xml.substringAfter("<xades:UnsignedSignatureProperties>")
            .substringBefore("</xades:UnsignedSignatureProperties>")
            .replace(oldValue = "signature-timestamp-1", newValue = "signature-timestamp-2")

    fun afterStamp(value: String): String {
        val marker = "</xades:SignatureTimeStamp>"
        require(xml.indexOf(marker) >= 0 && xml.indexOf(marker) == xml.lastIndexOf(marker))
        return xml.replace(oldValue = marker, newValue = "$marker$value")
    }

    private fun bytes(path: String): ByteArray = Files.readAllBytes(Paths.get(path))
}

private fun requireAdmitted(
    result: XmlSignatureTimestampVerification,
): List<XmlSignatureTimestampInput> {
    val checked = result.verification as XmlSignatureChecked
    check(checked.integrity == XmlSignatureCheckState.VALID)
    checkNotNull(checked.payload)
    return result.timestampInputs
}

private fun requireRejection(
    result: XmlSignatureTimestampVerification,
    reason: XmlSignatureRejection,
): Unit {
    val failure =
        (result.verification as XmlSignatureRejected).failure as XmlSignatureFailure.Signature
    check(failure.reason == reason && result.timestampInputs.isEmpty())
}

private fun checkContent(actual: List<ByteArray>, expected: List<ByteArray>): Unit {
    check(actual.size == expected.size)
    check(actual.indices.all { actual[it].contentEquals(expected[it]) })
}

private fun validationData(
    certificates: List<ByteArray> = emptyList(),
    crls: List<ByteArray> = emptyList(),
    ocsp: ByteArray? = null,
    uri: String? = null,
): String =
    validationContainer(
        buildString {
            if (certificates.isNotEmpty()) {
                append(
                    values(
                        container = CERTIFICATE_VALUES,
                        element = CERTIFICATE_ELEMENT,
                        bytes = certificates,
                    ),
                )
            }
            if (crls.isNotEmpty() || ocsp != null) {
                append("<xades:RevocationValues>")
                if (crls.isNotEmpty()) {
                    append(
                        values(
                            container = "CRLValues",
                            element = "EncapsulatedCRLValue",
                            bytes = crls,
                        ),
                    )
                }
                if (ocsp != null) {
                    append(
                        values(
                            container = "OCSPValues",
                            element = "EncapsulatedOCSPValue",
                            bytes = listOf(ocsp),
                        ),
                    )
                }
                append("</xades:RevocationValues>")
            }
        },
        uri,
    )

private fun crlProperty(lexicalLeaves: String): String =
    validationContainer(
        "<xades:RevocationValues><xades:CRLValues>$lexicalLeaves</xades:CRLValues></xades:RevocationValues>",
    )

private fun validationContainer(children: String, uri: String? = null): String {
    val hint = if (uri == null) "" else " URI=\"$uri\""
    return "<xades141:TimeStampValidationData xmlns:xades141=\"$VALIDATION_NAMESPACE\"$hint>" +
        "$children</xades141:TimeStampValidationData>"
}

private fun values(container: String, element: String, bytes: List<ByteArray>): String =
    bytes.joinToString(
        separator = "",
        prefix = "<xades:$container>",
        postfix = "</xades:$container>",
    ) {
        "<xades:$element>" + Base64.getEncoder().encodeToString(it) + "</xades:$element>"
    }

private const val SIGNATURE_FIXTURE_NAMESPACE: String = "urn:kotlinxmlsigner:synthetic:xades"
private const val VALIDATION_NAMESPACE: String = "http://uri.etsi.org/01903/v1.4.1#"

private fun signatureContainer(xml: String): String =
    xml.replace(oldValue = "TimeStampValidationData", newValue = "AnyValidationData")

private fun directChildren(container: String): String =
    container.substringAfter('>').substringBeforeLast("</")

private const val MATERIAL_FIXTURE_COUNT = 8
private const val EXCESS_CONTAINERS = 9
private const val CERTIFICATE_VALUES = "CertificateValues"
private const val CERTIFICATE_ELEMENT = "EncapsulatedX509Certificate"
