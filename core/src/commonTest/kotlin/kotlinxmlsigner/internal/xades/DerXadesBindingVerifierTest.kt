package kotlinxmlsigner.internal.xades

import dev.whyoleg.cryptography.algorithms.EC
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection

internal class DerXadesBindingVerifierTest {
    private val fixture = XadesBindingFixture()

    @Test
    fun bindsBothReferenceOrders() {
        val cases = listOf(BindingCase.PROPERTIES_FIRST, BindingCase.DATA_FIRST)
        for ((index, case) in cases.withIndex()) {
            val xml = fixture.document(case)
            for (profile in XmlXadesProfile.entries) {
                val outcome = fixture.verify(xml, profile)
                assertEquals(
                    expected = SignatureCheckState.VALID,
                    actual = outcome.result.integrityState,
                )
                val bound = assertIs<XadesBinding.Bound>(outcome.binding)
                assertEquals(expected = index, actual = bound.propertiesIndex)
                assertEquals(expected = 1 - index, actual = bound.payload.index)
                val refs = outcome.result.references
                assertEquals(expected = "#sp", actual = refs[index].reference.uri)
                assertEquals(expected = "#p", actual = refs[bound.payload.index].reference.uri)
            }
        }
    }

    @Test
    fun skipsUnauthenticatedProperties() {
        val xml = fixture.document()
        val changed =
            listOf(
                xml.replace(oldValue = ">data<", newValue = ">other<"),
                xml.replace(
                    oldValue = "<x:SignedSignatureProperties>",
                    newValue = "<x:SignedSignatureProperties> ",
                ),
            )
        for ((index, input) in changed.withIndex()) {
            val outcome = fixture.verify(input)
            val checks = outcome.result.references
            assertEquals(
                expected = SignatureCheckState.VALID,
                actual = outcome.result.signatureState,
            )
            assertEquals(expected = SignatureCheckState.INVALID, actual = checks[index].state)
            assertEquals(expected = SignatureCheckState.VALID, actual = checks[1 - index].state)
            assertEquals(expected = XadesBinding.NotAssessed, actual = outcome.binding)
        }
        val bad = fixture.verify(fixture.document(BindingCase.BAD_SIGNATURE))
        assertEquals(expected = SignatureCheckState.INVALID, actual = bad.result.signatureState)
        assertTrue(bad.result.references.all { it.state == SignatureCheckState.NOT_EVALUATED })
        assertEquals(expected = XadesBinding.NotAssessed, actual = bad.binding)
    }

    @Test
    fun distinguishesShapeFailures() {
        val xml = fixture.document()
        val wrong = xml.replace(oldValue = "#s\"", newValue = "#other\"")
        val mismatch = failure(fixture.verify(wrong))
        assertEquals(expected = XmlXadesProfileStatus.REJECTED, actual = mismatch.status)
        assertEquals(expected = "TARGET_OWNER_MISMATCH", actual = mismatch.code)
        assertNull(mismatch.propertiesIndex)
        val extra =
            xml.replace(oldValue = "</ds:Signature>", newValue = "<ds:Object/></ds:Signature>")
        unsupported(fixture.verify(extra), "DIRECT_SINGLE_OBJECT_ONLY")
        unsupported(
            fixture.verify(fixture.document(BindingCase.UNSIGNED)),
            "UNSIGNED_PROPERTIES_NOT_ASSESSED",
        )
    }

    @Test
    fun keepsOnlyVerifiedIndices() {
        val early = fixture.verify(fixture.document(BindingCase.INFO_COMMENTS))
        unsupported(early, "SIGNED_INFO_CANONICALIZATION")
        val late = fixture.verify(fixture.document(BindingCase.DATA_COMMENTS))
        val rejected = failure(late)
        assertEquals(expected = XmlXadesProfileStatus.UNSUPPORTED, actual = rejected.status)
        assertEquals(expected = "DATA_REFERENCE_TRANSFORMS", actual = rejected.code)
        assertEquals(expected = 1, actual = rejected.propertiesIndex)
    }

    @Test
    fun checksAuthenticatedMethod() {
        val inputs =
            listOf(
                XadesBindingFixture(EC.Curve.P384, SignatureMethod.ECDSA_SHA384, Sha2.SHA_384),
                XadesBindingFixture(EC.Curve.P521, SignatureMethod.ECDSA_SHA512, Sha2.SHA_512),
            )
        for (input in inputs) {
            unsupported(input.verify(), "SIGNATURE_ALGORITHM")
        }
    }

    @Test
    fun preservesBudgetOutcomes() {
        val limit =
            assertFailsWith<SignatureOperationException> {
                val _ = fixture.verify(limits = SignatureOperationLimits(maxSignedInfoBytes = 0))
            }
        assertEquals(expected = SignatureRejection.SIGNED_INFO_LIMIT, actual = limit.reason)
        val outcome = fixture.verify(limits = SignatureOperationLimits(maxReferenceBytes = 0))
        assertEquals(expected = XadesBinding.NotAssessed, actual = outcome.binding)
        for (check in outcome.result.references) {
            assertEquals(expected = SignatureCheckState.NOT_EVALUATED, actual = check.state)
            val failed = assertIs<SignatureFailure.Shape>(check.failure)
            assertEquals(
                expected = SignatureRejection.REFERENCE_BYTES_LIMIT,
                actual = failed.reason,
            )
        }
    }

    @Test
    fun propagatesCancellation() {
        assertFailsWith<CancellationException> {
            val _ = fixture.verify { throw CancellationException("Cancelled") }
        }
    }

    private fun failure(outcome: XadesBindingResult): XadesBinding.Failed {
        assertEquals(expected = SignatureCheckState.VALID, actual = outcome.result.integrityState)
        return assertIs<XadesBinding.Failed>(outcome.binding)
    }

    private fun unsupported(outcome: XadesBindingResult, reason: String) {
        val rejected = failure(outcome)
        assertEquals(expected = XmlXadesProfileStatus.UNSUPPORTED, actual = rejected.status)
        assertEquals(expected = reason, actual = rejected.code)
        assertNull(rejected.propertiesIndex)
    }
}
