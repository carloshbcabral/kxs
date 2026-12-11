package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlDetachedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm

/** Parser/profile failures must precede external acquisition and private-key access. */
internal class DetachedUriProfileCases(private val fixture: DetachedFixture) {
    private val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun run(): Unit {
        attributeCases()
        creationUriCases()
        referenceShapeCases()
    }

    private suspend fun attributeCases(): Unit {
        val missing =
            detachedRejectedMutation(
                fixture = fixture,
                xml = original.xml.replace(oldValue = " URI=\"$DETACHED_URI\"", newValue = ""),
                expected = "REFERENCE.MISSING_REFERENCE_CONTEXT",
            )
        val empty =
            detachedRejectedMutation(
                fixture = fixture,
                xml = detachedReferenceUriXml(original, ""),
                expected = UNSUPPORTED,
            )
        fixture.done(
            number = 121,
            observation = "URI_ABSENT_AND_EMPTY_REJECTED",
            operations = 2,
            probes = listOf(missing, empty),
            details = listOf("REFERENCE.MISSING_REFERENCE_CONTEXT", UNSUPPORTED),
        )
        baseAttributeCases()
        for ((offset, uri) in listOf("#", "#id", "$DETACHED_URI#part").withIndex()) {
            val probe =
                detachedRejectedMutation(
                    fixture = fixture,
                    xml = detachedReferenceUriXml(original, uri),
                    expected = UNSUPPORTED,
                )
            fixture.done(
                number = FIRST_FRAGMENT + offset,
                observation = UNSUPPORTED,
                probes = listOf(probe),
            )
        }
        val created = rejectCreation(uri = "payload.bin", expected = UNSUPPORTED)
        val relative =
            detachedRejectedMutation(
                fixture = fixture,
                xml = detachedReferenceUriXml(original, "payload.bin"),
                expected = UNSUPPORTED,
            )
        fixture.done(
            number = 135,
            observation = "RELATIVE_URI_REJECTED",
            operations = 2,
            probes = listOf(relative),
            details = listOf(created),
        )
    }

    private suspend fun baseAttributeCases(): Unit {
        val rootBase =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "<kxsds:Signature ",
                        newValue = "<kxsds:Signature xml:base=\"file:///kxs-never-open/\" ",
                    ),
                expected = STRUCTURE,
            )
        val infoBase =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "<kxsds:SignedInfo>",
                        newValue = "<kxsds:SignedInfo xml:base=\"file:///kxs-never-open/\">",
                    ),
                expected = STRUCTURE,
            )
        fixture.done(
            number = 122,
            observation = "XML_BASE_REJECTED",
            operations = 2,
            probes = listOf(rootBase, infoBase),
        )
    }

    private suspend fun creationUriCases(): Unit {
        val malformed = listOf("urn:kxs:%G0", "urn:kxs:\uD800", "urn:kxs:\u0000")
        for ((offset, uri) in malformed.withIndex()) {
            val code = rejectCreation(uri = uri, expected = "REFERENCE.MALFORMED_REFERENCE")
            if (offset == 0) {
                val del =
                    rejectCreation(
                        uri = "urn:kxs:\u007F",
                        expected = "REFERENCE.MALFORMED_REFERENCE",
                    )
                fixture.done(
                    number = FIRST_MALFORMED,
                    observation = code,
                    operations = 2,
                    details =
                        listOf(
                            "URI_MALFORMED_PERCENT=$code",
                            "URI_DEL_ASCII_MAX=$del",
                        ),
                )
            } else {
                fixture.done(number = FIRST_MALFORMED + offset, observation = code)
            }
        }
        val whitespace = listOf(" $DETACHED_URI", "$DETACHED_URI ", "urn:kxs:detached:\tpayload")
        val whiteCodes = whitespace.map { uri -> rejectCreation(uri = uri, expected = UNSUPPORTED) }
        fixture.done(
            number = 145,
            observation = "URI_WHITESPACE_REJECTED",
            operations = whitespace.size,
            details = whiteCodes,
        )
        val unicode = listOf("urn:kxs:caf\u00E9", "urn:kxs:cafe\u0301")
        val unicodeCodes = unicode.map { uri -> rejectCreation(uri = uri, expected = UNSUPPORTED) }
        fixture.done(
            number = 146,
            observation = "RAW_UNICODE_IRI_UNSUPPORTED",
            operations = unicode.size,
            details = unicodeCodes,
        )
    }

    private suspend fun referenceShapeCases(): Unit {
        val reference = elementXml("Reference")
        val duplicate =
            detachedRejectedMutation(
                fixture = fixture,
                xml = original.xml.replace(oldValue = reference, newValue = reference + reference),
                expected = STRUCTURE,
            )
        val keyInfo =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "</kxsds:Signature>",
                        newValue = "<kxsds:KeyInfo></kxsds:KeyInfo></kxsds:Signature>",
                    ),
                expected = STRUCTURE,
            )
        fixture.done(
            number = 148,
            observation = STRUCTURE,
            operations = 2,
            probes = listOf(duplicate, keyInfo),
            details =
                detachedRejectedDetails(
                    listOf("DUPLICATE_REFERENCE", "ROOT_KEYINFO"),
                    listOf(duplicate, keyInfo),
                ),
        )
        absentDescriptorCases()
        transformCases()
        parameterCases()
        digestCase()
    }

    private suspend fun absentDescriptorCases(): Unit {
        val reference = elementXml("Reference")
        val absent =
            detachedRejectedMutation(
                fixture = fixture,
                xml = original.xml.replace(oldValue = reference, newValue = ""),
                expected = STRUCTURE,
            )
        val missingDigest =
            detachedRejectedMutation(
                fixture = fixture,
                xml = original.xml.replace(oldValue = elementXml("DigestValue"), newValue = ""),
                expected = STRUCTURE,
            )
        val missingAlgorithm =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = " Algorithm=\"${XmlSignatureAlgorithm.RSA_SHA256.uri}\"",
                        newValue = "",
                    ),
                expected = STRUCTURE,
            )
        val absentProbes = listOf(absent, missingDigest, missingAlgorithm)
        fixture.done(
            number = 149,
            observation = STRUCTURE,
            operations = absentProbes.size,
            probes = absentProbes,
            details =
                detachedRejectedDetails(
                    listOf(
                        "ABSENT_REFERENCE",
                        "MISSING_DIGEST_VALUE",
                        "MISSING_SIGNATURE_ALGORITHM",
                    ),
                    absentProbes,
                ),
        )
    }

    private suspend fun transformCases(): Unit {
        val transforms =
            listOf(
                """<kxsds:Transforms><kxsds:Transform Algorithm="$DETACHED_EXCLUSIVE"></kxsds:Transform></kxsds:Transforms>""",
                "<kxsds:Transforms></kxsds:Transforms>",
            )
        val transformProbes = transforms.map { value ->
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "<kxsds:DigestMethod",
                        newValue = value + "<kxsds:DigestMethod",
                    ),
                expected = "SIGNATURE.UNSUPPORTED_TRANSFORM",
            )
        }
        fixture.done(
            number = 150,
            observation = "REFERENCE_TRANSFORMS_PRESENCE_REJECTED",
            operations = transforms.size,
            probes = transformProbes,
        )
    }

    private suspend fun parameterCases(): Unit {
        val parameterProbes =
            listOf("", "kxsds").map { prefixes ->
                val parameter =
                    """<ec:InclusiveNamespaces xmlns:ec="$DETACHED_EXCLUSIVE" PrefixList="$prefixes"></ec:InclusiveNamespaces>"""
                detachedRejectedMutation(
                    fixture = fixture,
                    xml =
                        original.xml.replace(
                            oldValue = "</kxsds:CanonicalizationMethod>",
                            newValue = parameter + "</kxsds:CanonicalizationMethod>",
                        ),
                    expected = UNSUPPORTED_PARAMETERS,
                )
            }
        val canonical =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "Algorithm=\"$DETACHED_EXCLUSIVE\"",
                        newValue = "Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"",
                    ),
                expected = "SIGNATURE.UNSUPPORTED_CANONICALIZATION",
            )
        val methodParameter =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "</kxsds:SignatureMethod>",
                        newValue = METHOD_PARAMETER + "</kxsds:SignatureMethod>",
                    ),
                expected = UNSUPPORTED_PARAMETERS,
            )
        val probes = parameterProbes + listOf(canonical, methodParameter)
        fixture.done(
            number = 151,
            observation = "CANONICAL_AND_SIGNATURE_METHOD_POLICY_REJECTIONS",
            operations = probes.size,
            probes = probes,
            details =
                detachedRejectedDetails(
                    listOf(
                        "INCLUSIVE_NAMESPACES_EMPTY",
                        "INCLUSIVE_NAMESPACES_PREFIX",
                        "NON_EXCLUSIVE_CANONICALIZATION",
                        "SIGNATURE_METHOD_PARAMETER",
                    ),
                    probes,
                ),
        )
    }

    private suspend fun digestCase(): Unit {
        val digest =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "http://www.w3.org/2001/04/xmlenc#sha256",
                        newValue = "http://www.w3.org/2001/04/xmlenc#sha512",
                    ),
                expected = "SIGNATURE.UNSUPPORTED_DIGEST_ALGORITHM",
            )
        val parameter =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "</kxsds:DigestMethod>",
                        newValue = METHOD_PARAMETER + "</kxsds:DigestMethod>",
                    ),
                expected = UNSUPPORTED_PARAMETERS,
            )
        val manifest =
            detachedRejectedMutation(
                fixture = fixture,
                xml =
                    original.xml.replace(
                        oldValue = "URI=\"$DETACHED_URI\"",
                        newValue =
                            """URI="$DETACHED_URI" Type="http://www.w3.org/2000/09/xmldsig#Manifest"""",
                    ),
                expected = "SIGNATURE.UNSUPPORTED_MANIFEST",
            )
        val noCapacity = detachedZeroReferenceCap(fixture)
        val probes = listOf(digest, parameter, manifest, noCapacity)
        fixture.done(
            number = 152,
            observation = "DIGEST_AND_REFERENCE_POLICY_REJECTIONS",
            operations = probes.size,
            probes = probes,
            details =
                detachedRejectedDetails(
                    listOf(
                        "UNSUPPORTED_DIGEST_ALGORITHM",
                        "DIGEST_METHOD_PARAMETER",
                        "REFERENCE_MANIFEST_TYPE",
                        "ZERO_REFERENCE_CAPACITY",
                    ),
                    probes,
                ),
        )
    }

    private suspend fun rejectCreation(uri: String, expected: String): String {
        val sentinel = UnavailableDetachedKey()
        val result =
            fixture.creator.createDetached(
                content = original.content,
                privateKey = sentinel,
                publicKey = original.pair.public,
                options = XmlDetachedSignatureOptions(referenceUri = uri),
            )
        val actual = detachedCreationFailure(result)
        check(actual == expected && sentinel.reads.get() == 0)
        return actual
    }

    private fun elementXml(name: String): String {
        val closing = "</kxsds:$name>"
        val start = original.xml.indexOf("<kxsds:$name")
        val end = original.xml.indexOf(closing)
        check(start >= 0 && end > start)
        return original.xml.substring(
            startIndex = start,
            endIndex = end + closing.length,
        )
    }

    private companion object {
        const val FIRST_FRAGMENT: Int = 123
        const val FIRST_MALFORMED: Int = 142
        const val UNSUPPORTED: String = "REFERENCE.UNSUPPORTED_REFERENCE"
        const val STRUCTURE: String = "SIGNATURE.STRUCTURE"
        const val UNSUPPORTED_PARAMETERS: String = "SIGNATURE.UNSUPPORTED_PARAMETERS"
        const val METHOD_PARAMETER: String = "<kxsds:Parameter></kxsds:Parameter>"
    }
}
