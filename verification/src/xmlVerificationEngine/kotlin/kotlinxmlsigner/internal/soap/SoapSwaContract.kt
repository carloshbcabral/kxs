package kotlinxmlsigner.internal.soap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

private const val ROUTING = "route"
private const val VERIFICATION = "verify"
private const val FIRST = "<one@test>"
private const val SECOND = "<two@test>"
private const val FIRST_URI = "cid:one%40test"
private const val SECOND_URI = "cid:two@test"
private const val TOTAL = 3
private const val DIGEST = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

private fun attachmentReference(uri: String, algorithm: String): String =
    """<Reference URI="$uri"><Transforms><Transform Algorithm="$algorithm"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>$DIGEST</DigestValue></Reference>"""

private fun message(namespace: String, pinned: Boolean): String {
    val first = attachmentReference(uri = FIRST_URI, algorithm = SWA_COMPLETE_TRANSFORM)
    val second = attachmentReference(uri = SECOND_URI, algorithm = SWA_CONTENT_TRANSFORM)
    return soapEnvelope(namespace, pinned)
        .replace(oldValue = "</SignedInfo>", newValue = "$first$second</SignedInfo>")
}

private class SwaCase(private val namespace: String, private val dispatcher: CoroutineDispatcher) {
    private val key = SoapHandle()
    private val credential =
        SoapVerificationCredential.Pinned(
            SoapCertificatePin { decode ->
                check(decode(2).contentEquals(byteArrayOf(1, 2)))
                key
            },
        )
    private val options =
        SignatureVerificationOptions(
            xml = XmlLimits(),
            reference = XmlSignatureReferenceLimits(),
            signature = XmlSignatureLimits(),
            receipt = XmlSignatureReceiptLimits(),
            rsa = XmlSignatureRsaPolicy(),
        )
    private val requirements =
        SoapSwaRequirements(isTimestampRequired = true, headers = listOf(routingHeader))
    private val header = SoapSwaHeaders { id, capacity ->
        check(id == FIRST && capacity == TOTAL)
        "H".encodeToByteArray()
    }
    private val media = SoapAttachmentMedia.BINARY_OCTETS
    private val first =
        SoapSwaPart(
            contentId = FIRST,
            media = media,
            bytes = "A".encodeToByteArray(),
            completeHeaders = header,
        )
    private val second = SoapSwaPart(SECOND, media, "B".encodeToByteArray())
    private val parts = listOf(second, first)
    private val limits = SoapSwaLimits(maxInputBytes = 2, maxDigestBytes = TOTAL)

    private suspend fun verify(
        probe: SoapProbe,
        direct: SoapHandle? = null,
        inputs: List<SoapSwaPart> = parts,
        budget: SoapSwaLimits = limits,
    ): SwaEvidence {
        val worker =
            SoapSwaVerification(
                options = options,
                attachmentLimits = budget,
                dispatcher = dispatcher,
                createCrypto = { checkpoint ->
                    checkpoint()
                    probe
                },
                content = { bytes, type, available ->
                    check(type == media)
                    val copy = bytes.copyOf()
                    bytes.fill(0)
                    check(available.maxOutputBytes == if (copy.decodeToString() == "A") 2 else 1)
                    copy
                },
            )
        return worker.verify(
            xml = message(namespace, pinned = direct == null),
            credential = direct?.let { SoapVerificationCredential.Key(it) } ?: credential,
            parts = inputs,
            requirements = requirements,
            project = direct == null,
        )
    }

    suspend fun success() {
        val direct = SoapProbe(key)
        val checked = verify(direct, key)
        check(checked.check == SoapSwaCheck.AUTHENTICATED && checked.authenticated == null)
        check(direct.observed == listOf(VERIFICATION, ROUTING, "data", "time", "HA", "B"))
        val probe = SoapProbe(key)
        val result = verify(probe)
        check(result.check == SoapSwaCheck.AUTHENTICATED)
        val proof = checkNotNull(result.authenticated)
        check(probe.observed == listOf(VERIFICATION, ROUTING, "data", "time", "cert", "HA", "B"))
        check(
            proof.body.referenceIndex == 1 &&
                proof.headers.getValue(routingHeader).referenceIndex == 0,
        )
        check(proof.attachments.map { it.signatureUri } == listOf(FIRST_URI, SECOND_URI))
        proof.attachments.first().copyBytes().fill(0)
        check(proof.attachments.map { it.copyBytes().decodeToString() } == listOf("A", "B"))
        check(parts.map { it.bytes.decodeToString() } == listOf("B", "A"))
    }

    suspend fun failures() {
        val wrong = SoapProbe(key)
        verify(wrong, SoapHandle()).requireFailure(SoapSwaCheck.SIGNATURE_MISMATCH)
        check(wrong.observed == listOf(VERIFICATION))
        val xml = SoapProbe(key, "data")
        verify(xml).requireFailure(SoapSwaCheck.XML_REFERENCE_MISMATCH)
        check(xml.observed == listOf(VERIFICATION, ROUTING, "data"))
        val failed = SoapProbe(key, "B")
        verify(failed).requireFailure(SoapSwaCheck.ATTACHMENT_DIGEST_MISMATCH)
        check(failed.observed.takeLast(2) == listOf("HA", "B"))
        val missing = SoapProbe(key)
        try {
            verify(missing, inputs = listOf(first))
            error("Unmatched reference admitted")
        } catch (failure: SoapAttachmentMembershipException) {
            check(failure.reason == SoapAttachmentMembershipFailure.UNMATCHED_CONTENT_ID)
        }
        check(missing.observed.isEmpty())
    }

    suspend fun bounds() {
        val oversized = SoapSwaHeaders { _, _ -> ByteArray(TOTAL + 1) }
        expectLimit {
            verify(SoapProbe(key), inputs = listOf(second, first.copy(completeHeaders = oversized)))
        }
        expectLimit { verify(SoapProbe(key), budget = limits.copy(maxInputBytes = 1)) }
    }
}

private fun SwaEvidence.requireFailure(expected: SoapSwaCheck) {
    check(check == expected && authenticated == null)
}

private suspend fun expectLimit(block: suspend () -> Unit) {
    try {
        block()
        error("Attachment limit ignored")
    } catch (failure: SignatureOperationException) {
        check(failure.reason == SignatureRejection.RESOURCE_BYTES_LIMIT)
    }
}

private enum class Stop {
    RENDER,
    MATCH,
    OVERFLOW,
}

private suspend fun finish(stop: Stop) {
    val context = currentCoroutineContext()
    val work =
        SoapSwaDigestWork(
            limits = SoapSwaLimits(maxInputBytes = 1, maxDigestBytes = 1),
            xmlLimits = XmlLimits(),
            maxReferenceBytes = 1,
            content = { bytes, _, _ ->
                when (stop) {
                    Stop.RENDER -> {
                        context.job.cancel()
                        bytes
                    }
                    Stop.MATCH -> {
                        bytes
                    }
                    Stop.OVERFLOW -> {
                        ByteArray(2)
                    }
                }
            },
            checkpoint = { context.ensureActive() },
        )
    work.match(
        references = listOf(SoapSwaReference(FIRST_URI, byteArrayOf(0), SoapSwaTransform.CONTENT)),
        indexes = intArrayOf(0),
        parts = listOf(SoapSwaPart(FIRST, SoapAttachmentMedia.BINARY_OCTETS, byteArrayOf(1))),
        crypto = { _, _ ->
            check(stop == Stop.MATCH)
            context.job.cancel()
            false
        },
    )
    error("Unexpected attachment result")
}

internal suspend fun checkSwaVerification(dispatcher: CoroutineDispatcher) {
    for (namespace in listOf(SOAP_11, SOAP_12)) {
        val example = SwaCase(namespace, dispatcher)
        example.success()
        example.failures()
        example.bounds()
    }
    expectLimit { finish(Stop.OVERFLOW) }
    for (stop in listOf(Stop.RENDER, Stop.MATCH)) {
        coroutineScope {
            val task = launch { finish(stop) }
            task.join()
            check(task.isCancelled)
        }
    }
}
