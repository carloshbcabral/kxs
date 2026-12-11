package kotlinxmlsigner.privatefixtures

import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Security
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlCanonicalComment
import kotlinxmlsigner.XmlCanonicalText
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadCoverageRejection
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReceiptRejection
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

private const val FACADE_MATRIX_SHA: String =
    "69b5454bbaf5327814c523014b779ca65c7c6ef8ba1c85e68a666c5c8fb65e60"
private const val FACADE_CASE_COUNT = 22
private const val FACADE_ENV_URI: String = "urn:env"
private const val DS: String = "http://www.w3.org/2000/09/xmldsig#"
private val ENVELOPE: XmlExpandedName =
    XmlExpandedName(namespaceUri = FACADE_ENV_URI, localName = "Envelope")
private val PAYLOAD: XmlExpandedName =
    XmlExpandedName(namespaceUri = "urn:payload", localName = "Payload")

/** Public facade supplement; all inputs are existing synthetic independently signed fixtures. */
internal object PublicFacadeSmoke {
    @JvmStatic
    fun main(arguments: Array<String>) = runBlocking {
        require(arguments.size == 1)
        val inputs = Path.of(arguments.single()).toAbsolutePath().normalize()
        val run = FacadeCases(inputs)
        run.execute()
    }
}

private class FacadeCases(private val inputs: Path) {
    private val base: String = xml("BASE_A2048")
    private val key: PublicKey = facadeKey(inputs = inputs, id = "A2048")
    private val verifier: XmlSignatureVerifier = XmlSignatureVerifier()
    private val idPolicy: XmlSignatureIdPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
    private val outcomes: MutableList<Pair<String, Boolean>> = ArrayList()

    suspend fun execute() {
        selectionAndPayloadCases()
        locationCases()
        invalidReferenceCases()
        limitsCases()
        namespaceAndCommentsCases()
        commentsAndOwnershipCases()
        check(
            outcomes.size == FACADE_CASE_COUNT &&
                outcomes.map { it.first }.distinct().size == FACADE_CASE_COUNT,
        )
        val passedCount = outcomes.count { it.second }
        val rows =
            outcomes.joinToString(",") { (id, pass) ->
                """{"id":"$id","status":"${if (pass) "PASS" else "FAIL"}"}"""
            }
        System.out.println(
            """{"schema":"public-facade-smoke-v1","completed":true,"count":22,"passed":$passedCount,"allPassed":${passedCount == FACADE_CASE_COUNT},"matrixSha256":"$FACADE_MATRIX_SHA","full144":"NEX","sixAdapters":"NEX","ART":"NEX","cases":[$rows]}""",
        )
        check(passedCount == FACADE_CASE_COUNT) { "Public facade supplement failed." }
    }

    private suspend fun selectionAndPayloadCases(): Unit {
        case("FS001") {
            val result = checked()
            admitted(result)
            val payload = checkNotNull(result.payload)
            check(payload.referenceIndex == 0)
            check(payload.canonicalization.uri == "http://www.w3.org/2006/12/xml-c14n11")
            check(
                payload.root.attributes().any {
                    it.name.localName == "Id" && it.canonicalValue == "p1"
                },
            )
            val content = payload.root.content()
            check(content.filterIsInstance<XmlCanonicalText>().single().canonicalValue == "café😀")
            check(content.filterIsInstance<XmlPayloadElement>().single().name.localName == "Value")
            check(content.none { it is XmlCanonicalComment })
            check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
            check(result.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
        }
        case("FS002") { admitted(checked(selection = exactSignature())) }
        case("FS003") {
            signatureRejected(
                verifier.verify("<r/>", key, requirement()),
                XmlSignatureRejection.SIGNATURE_SELECTION,
            )
        }
        val extraSignature =
            base.replace(oldValue = "</e:Envelope>", newValue = "<ds:Signature/></e:Envelope>")
        case("FS004") {
            signatureRejected(verify(extraSignature), XmlSignatureRejection.SIGNATURE_SELECTION)
        }
        case("FS005") { admitted(checked(extraSignature, selection = exactSignature())) }
        case("FS006") {
            mismatch(checked(requirement = requirement(location = location(path = listOf(1)))))
        }
    }

    private suspend fun locationCases(): Unit {
        case("FS007") {
            locationMismatch(
                checked(
                    requirement =
                        requirement(
                            location =
                                location(
                                    name =
                                        XmlExpandedName(
                                            namespaceUri = "urn:other",
                                            localName = "Payload",
                                        ),
                                ),
                        ),
                ),
            )
        }
        case("FS008") {
            locationMismatch(
                checked(
                    requirement =
                        requirement(
                            location =
                                location(
                                    parent =
                                        XmlExpandedName(
                                            namespaceUri = FACADE_ENV_URI,
                                            localName = "Other",
                                        ),
                                ),
                        ),
                ),
            )
        }
        case("FS009") {
            val result = checked(key = facadeKey(inputs = inputs, id = "B2048"))
            check(result.signature == XmlSignatureCheckState.INVALID)
            check(result.references.all { it.state == XmlSignatureCheckState.NOT_EVALUATED })
            check(
                result.payload == null &&
                    result.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
            )
        }
    }

    private suspend fun invalidReferenceCases(): Unit {
        case("FS010") {
            val result = checked(xml("XV012_BAD_DIGEST"))
            check(result.signature == XmlSignatureCheckState.VALID)
            check(result.integrity == XmlSignatureCheckState.INVALID)
            check(result.references.single().state == XmlSignatureCheckState.INVALID)
            check(result.payload == null)
        }
        case("FS011") {
            val result = verifier.verify(base, key, requirement())
            check(result is XmlSignatureChecked)
            check(result.signature == XmlSignatureCheckState.VALID)
            val reference = result.references.single()
            check(reference.state == XmlSignatureCheckState.NOT_EVALUATED)
            val failure = reference.failure
            check(
                failure is XmlSignatureFailure.Reference &&
                    failure.reason == XmlSignatureReferenceRejection.UNRESOLVED_REFERENCE,
            )
            check(result.payload == null)
        }
        case("FS012") {
            val duplicate =
                base.replace(
                    oldValue = "</e:Envelope>",
                    newValue = """<p:Payload Id="p1"/></e:Envelope>""",
                )
            val result = verify(duplicate)
            check(result is XmlSignatureRejected)
            val failure = result.failure
            check(
                failure is XmlSignatureFailure.Reference &&
                    failure.reason == XmlSignatureReferenceRejection.DUPLICATE_ID,
            )
        }
    }

    private suspend fun limitsCases(): Unit {
        case("FS013") {
            val result = verify("<!DOCTYPE r><r/>")
            check(result is XmlSignatureRejected)
            val failure = result.failure
            check(
                failure is XmlSignatureFailure.Xml && failure.reason == XmlRejection.DTD_FORBIDDEN,
            )
        }
        case("FS014") {
            val limited =
                XmlSignatureVerifier(
                    receiptLimits = XmlSignatureReceiptLimits(maxReceiptEvents = 0),
                )
            val result =
                limited.verify(
                    xml = base,
                    key = key,
                    requiredPayload = requirement(),
                    idPolicy = idPolicy,
                )
            check(result is XmlSignatureChecked)
            check(result.signature == XmlSignatureCheckState.VALID)
            val reference = result.references.single()
            check(reference.state == XmlSignatureCheckState.NOT_EVALUATED)
            val failure = reference.failure
            check(
                failure is XmlSignatureFailure.Receipt &&
                    failure.reason == XmlSignatureReceiptRejection.EVENT_LIMIT,
            )
            check(result.payload == null)
        }
        case("FS015") { mismatch(checked(requirement = requirement(referenceIndex = 1))) }
    }

    private suspend fun namespaceAndCommentsCases(): Unit {
        case("FS016") {
            val binding =
                XmlRequiredNamespaceBinding(
                    at = location(),
                    prefix = "p",
                    expectedNamespaceUri = "urn:payload",
                )
            admitted(
                checked(
                    xml("METHOD_EXCLUSIVE"),
                    requirement = requirement(bindings = listOf(binding)),
                ),
            )
        }
        case("FS017") {
            val binding =
                XmlRequiredNamespaceBinding(
                    at = location(),
                    prefix = "e",
                    expectedNamespaceUri = FACADE_ENV_URI,
                )
            val result =
                checked(
                    xml("METHOD_EXCLUSIVE"),
                    requirement = requirement(bindings = listOf(binding)),
                )
            coverageReason(result, XmlPayloadCoverageRejection.NAMESPACE_NOT_COMMITTED)
        }
        case("FS018") {
            val result = checked(requirement = requirement(comments = XmlPayloadComments.REQUIRE))
            coverageReason(result, XmlPayloadCoverageRejection.COMMENTS_NOT_COMMITTED)
        }
    }

    private suspend fun commentsAndOwnershipCases(): Unit {
        case("FS019") {
            val result =
                checked(
                    xml("XPOINTER_ID_COMMENTS"),
                    requirement = requirement(comments = XmlPayloadComments.REQUIRE),
                )
            admitted(result)
            val comments =
                checkNotNull(result.payload).root.content().filterIsInstance<XmlCanonicalComment>()
            check(comments.single().canonicalValue == "keep")
        }
        case("FS020") {
            val wrong =
                XmlSignatureSelection.At(
                    XmlElementLocation(
                        elementPath = listOf(2),
                        expectedName = XmlExpandedName(namespaceUri = DS, localName = "Signature"),
                        expectedParentName = PAYLOAD,
                    ),
                )
            signatureRejected(verify(selection = wrong), XmlSignatureRejection.SIGNATURE_SELECTION)
        }
        case("FS021") { facadeOwnedChildCancellation { verify() } }
        case("FS022") {
            val before = Security.getProviders()
            val result = checked()
            val root = checkNotNull(result.payload).root
            root.attributes()
            root.content()
            root.canonicalNamespaces()
            root.enclosingXmlContext()
            val after = Security.getProviders()
            check(before.size == after.size && before.indices.all { before[it] === after[it] })
        }
    }

    // Test-report boundary: retain unexpected fixture exceptions as FAIL; never suppress caller
    // cancellation or Error. Review this exception if recovery or product work is added.
    @Suppress("TooGenericExceptionCaught")
    private suspend fun case(id: String, action: suspend () -> Unit) {
        var isPassed = false
        try {
            action()
            currentCoroutineContext().ensureActive()
            isPassed = true
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            facadeFailureDiagnostic(id = id, failure = failure)
        }
        outcomes.add(id to isPassed)
    }

    private suspend fun verify(
        xml: String = base,
        key: PublicKey = this.key,
        requirement: XmlPayloadRequirement = requirement(),
        selection: XmlSignatureSelection = XmlSignatureSelection.Unique,
    ): XmlSignatureVerification =
        verifier.verify(
            xml = xml,
            key = key,
            requiredPayload = requirement,
            signatureSelection = selection,
            idPolicy = idPolicy,
        )

    private suspend fun checked(
        xml: String = base,
        key: PublicKey = this.key,
        requirement: XmlPayloadRequirement = requirement(),
        selection: XmlSignatureSelection = XmlSignatureSelection.Unique,
    ): XmlSignatureChecked {
        val result = verify(xml = xml, key = key, requirement = requirement, selection = selection)
        check(result is XmlSignatureChecked)
        return result
    }

    private fun xml(id: String): String =
        Files.readString(inputs.resolve("fixtures/$id/source.xml"))
}

private fun admitted(result: XmlSignatureChecked) {
    check(result.signature == XmlSignatureCheckState.VALID)
    check(result.integrity == XmlSignatureCheckState.VALID)
    check(result.references.all { it.state == XmlSignatureCheckState.VALID })
    check(
        result.coverage.state == XmlPayloadCoverageState.MATCH && result.coverage.failure == null,
    )
    checkNotNull(result.payload)
}

private fun mismatch(result: XmlSignatureChecked) {
    check(
        result.signature == XmlSignatureCheckState.VALID &&
            result.integrity == XmlSignatureCheckState.VALID,
    )
    check(result.coverage.state == XmlPayloadCoverageState.MISMATCH && result.payload == null)
}

private fun locationMismatch(result: XmlSignatureChecked) =
    coverageReason(result, XmlPayloadCoverageRejection.LOCATION_MISMATCH)

private fun coverageReason(result: XmlSignatureChecked, expected: XmlPayloadCoverageRejection) {
    mismatch(result)
    val failure = result.coverage.failure
    check(failure is XmlSignatureFailure.Coverage && failure.reason == expected)
}

private fun signatureRejected(
    result: XmlSignatureVerification,
    expected: XmlSignatureRejection,
) {
    check(result is XmlSignatureRejected)
    val failure = result.failure
    check(failure is XmlSignatureFailure.Signature && failure.reason == expected)
}

private fun exactSignature(): XmlSignatureSelection =
    XmlSignatureSelection.At(
        XmlElementLocation(
            elementPath = listOf(2),
            expectedName = XmlExpandedName(namespaceUri = DS, localName = "Signature"),
            expectedParentName = ENVELOPE,
        ),
    )

private fun requirement(
    location: XmlElementLocation = location(),
    referenceIndex: Int = 0,
    comments: XmlPayloadComments = XmlPayloadComments.EXCLUDE,
    bindings: List<XmlRequiredNamespaceBinding> = emptyList(),
): XmlPayloadRequirement =
    XmlPayloadRequirement(
        location = location,
        referenceIndex = referenceIndex,
        comments = comments,
        requiredNamespaceBindings = bindings,
    )

private fun location(
    path: List<Int> = listOf(0),
    name: XmlExpandedName = PAYLOAD,
    parent: XmlExpandedName = ENVELOPE,
): XmlElementLocation =
    XmlElementLocation(elementPath = path, expectedName = name, expectedParentName = parent)

// This control observes a deliberately cancelled owned child; caller cancellation is not a result.
// Keep the exception local and review it if the child-control boundary changes.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun facadeOwnedChildCancellation(operation: suspend () -> Unit): Unit {
    val parentContext = currentCoroutineContext()
    val job = Job()
    job.cancel()
    var isCancelled = false
    try {
        withContext(job) { operation() }
    } catch (_: CancellationException) {
        parentContext.ensureActive()
        isCancelled = true
    }
    check(isCancelled)
}

/** Configurable diagnostic stream; no exception messages, XML, key bytes or provider text. */
private fun facadeFailureDiagnostic(
    id: String,
    failure: Exception,
    output: PrintStream = System.err,
): Unit {
    val frame = failure.stackTrace.firstOrNull()
    val source =
        frame?.let { value -> "${value.className}:${value.methodName}:${value.lineNumber}" }
            ?: "null:null:null"
    output.println("$id: ${failure.javaClass.name}; source=$source")
}

private fun facadeKey(inputs: Path, id: String): PublicKey =
    KeyFactory.getInstance("RSA")
        .generatePublic(
            X509EncodedKeySpec(Files.readAllBytes(inputs.resolve("fixtures/$id.public.x509"))),
        )
