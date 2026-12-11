package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureRejected

internal class DetachedUriResourceCases(private val fixture: DetachedFixture) {
    private val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun run(): Unit {
        requirementAndMissing()
        callbackAndRawContent()
        offlineIdentifiers()
    }

    private suspend fun requirementAndMissing(): Unit {
        val mismatch =
            fixture.verify(
                xml = original.xml,
                key = original.pair.public,
                content = original.content,
                identity = DetachedUriRequirement(requiredUri = "urn:kxs:detached:other"),
            )
        val actual =
            detachedVerificationFailure(
                probe = mismatch,
                expected = "REFERENCE.LOCATION_MISMATCH",
                calls = 0,
            )
        val checked = detachedChecked(mismatch)
        check(checked.coverage == XmlPayloadCoverageState.MISMATCH)
        check(
            checked.referenceUri == DETACHED_URI &&
                checked.requiredReferenceUri == "urn:kxs:detached:other",
        )
        fixture.done(number = 126, observation = actual, probes = listOf(mismatch))
        val missing = fixture.verify(xml = original.xml, key = original.pair.public, content = null)
        val missingCode =
            detachedVerificationFailure(
                probe = missing,
                expected = "REFERENCE.UNRESOLVED_REFERENCE",
                calls = 1,
            )
        check(missing.resolver.deliveries.get() == 0)
        fixture.done(number = 127, observation = missingCode, probes = listOf(missing))
        closedAndComment()
    }

    private suspend fun closedAndComment(): Unit {
        val closed =
            fixture.verifier.verify(
                xml = original.xml,
                key = original.pair.public,
                requiredPayload =
                    XmlPayloadRequirement(
                        location =
                            XmlElementLocation(
                                elementPath = emptyList(),
                                expectedParentName = null,
                                expectedName =
                                    XmlExpandedName(
                                        namespaceUri = DETACHED_DS,
                                        localName = "Signature",
                                    ),
                            ),
                    ),
            )
        check(
            closed is XmlSignatureRejected &&
                detachedFailure(closed.failure) == "REFERENCE.UNSUPPORTED_REFERENCE",
        )
        fixture.done(number = 128, observation = "DEFAULT_ENTRYPOINT_EXTERNAL_REFERENCE_REJECTED")
        val xml = fixture.originals[DetachedBody.OPAQUE_XML.ordinal]
        val altered =
            xml.content
                .decodeToString()
                .replace(oldValue = "raw-comment", newValue = "raw-commenT")
                .encodeToByteArray()
        check(!altered.contentEquals(xml.content))
        val comment = fixture.verify(xml = xml.xml, key = xml.pair.public, content = altered)
        detachedInvalid(probe = comment, signatureIsValid = true)
        fixture.done(
            number = 129,
            observation = "RAW_ATTACHMENT_COMMENT_AUTHENTICATED",
            probes = listOf(comment),
        )
    }

    private suspend fun callbackAndRawContent(): Unit {
        val resolver =
            DetachedResolver(
                expectedUri = DETACHED_URI,
                expectedMaxBytes = DETACHED_RESOURCE_CAP,
                source = {
                    throw IllegalStateException("SYNTHETIC_DETACHED_MESSAGE_MUST_NOT_ESCAPE")
                },
            )
        val failure =
            fixture.probe(xml = original.xml, key = original.pair.public, resolver = resolver)
        val code =
            detachedVerificationFailure(
                probe = failure,
                expected = "SIGNATURE.RESOURCE_RESOLUTION_FAILURE",
                calls = 1,
            )
        check(resolver.deliveries.get() == 0)
        fixture.done(number = 130, observation = code, probes = listOf(failure))
        roundTrip(
            number = 131,
            content = fixture.content(DetachedBody.OPAQUE_XML),
            observation = "OPAQUE_DTD_COMMENT_PI_BYTES_VALID",
        )
        roundTrip(
            number = 132,
            content = "<p".encodeToByteArray(),
            observation = "MALFORMED_XML_ATTACHMENT_RAW_VALID",
        )
    }

    private suspend fun offlineIdentifiers(): Unit {
        val http =
            fixture.create(
                pair = original.pair,
                content = original.content,
                referenceUri = HTTP_URI,
            )
        val httpProbe =
            fixture.verify(
                xml = http.xml,
                key = original.pair.public,
                content = original.content,
                identity = DetachedUriRequirement(referenceUri = HTTP_URI),
            )
        detachedValid(probe = httpProbe, content = original.content, referenceUri = HTTP_URI)
        fixture.done(
            number = 133,
            observation = "HTTP_TOKEN_OFFLINE_MAP_VALID",
            operations = 2,
            probes = listOf(httpProbe),
        )
        val file =
            fixture.create(
                pair = original.pair,
                content = original.content,
                referenceUri = FILE_URI,
            )
        val fileProbe =
            fixture.verify(
                xml = file.xml,
                key = original.pair.public,
                content = original.content,
                identity = DetachedUriRequirement(referenceUri = FILE_URI),
            )
        detachedValid(probe = fileProbe, content = original.content, referenceUri = FILE_URI)
        fixture.done(
            number = 134,
            observation = "FILE_TOKEN_OFFLINE_MAP_VALID",
            operations = 2,
            probes = listOf(fileProbe),
        )
        missingIdentifiers(http = http.xml, file = file.xml)
    }

    private suspend fun missingIdentifiers(http: String, file: String): Unit {
        for ((offset, value) in listOf(http to HTTP_URI, file to FILE_URI).withIndex()) {
            val missing =
                fixture.verify(
                    xml = value.first,
                    key = original.pair.public,
                    content = null,
                    identity = DetachedUriRequirement(referenceUri = value.second),
                )
            detachedVerificationFailure(
                probe = missing,
                expected = "REFERENCE.UNRESOLVED_REFERENCE",
                calls = 1,
            )
            fixture.done(
                number = FIRST_MISSING_TOKEN + offset,
                observation = "MISSING_RESOURCE_NO_DEFAULT_FETCH",
                probes = listOf(missing),
            )
        }
    }

    private suspend fun roundTrip(number: Int, content: ByteArray, observation: String): Unit {
        val created = fixture.create(pair = original.pair, content = content)
        val probe = fixture.verify(xml = created.xml, key = original.pair.public, content = content)
        detachedValid(probe = probe, content = content)
        fixture.done(
            number = number,
            observation = observation,
            operations = 2,
            probes = listOf(probe),
        )
    }

    private companion object {
        const val HTTP_URI: String = "https://127.0.0.1:1/kxs-never-fetch"
        const val FILE_URI: String = "file:///kxs-detached-never-open"
        const val FIRST_MISSING_TOKEN: Int = 136
    }
}
