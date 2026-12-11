package kotlinxmlsigner.privatefixtures.ecformat

import kotlinx.coroutines.CancellationException
import kotlinxmlsigner.internal.signature.EcdsaFormatException
import kotlinxmlsigner.internal.signature.EcdsaFormatLimits
import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat
import kotlinxmlsigner.internal.signature.ecdsaFormatNative

internal object EcAbortCases {
    fun run(recipe: EcRecipe): Unit {
        when (recipe.operation) {
            EcOperation.CHECKPOINT -> checkpoint(recipe)
            EcOperation.NATIVE_GUARD -> nativeGuard(recipe.values.single())
            EcOperation.LIMIT_CONSTRUCTOR -> limitConstructor(recipe)
            EcOperation.ZERO_LIMIT -> zero(recipe)
            EcOperation.PAIR,
            EcOperation.INVALID_PAIR,
            EcOperation.RAW_LENGTH,
            EcOperation.DER_OVERSIZE_MAGNITUDE,
            EcOperation.BUDGET,
            EcOperation.INPUT_SNAPSHOT,
            EcOperation.OUTPUT_OWNERSHIP,
            EcOperation.DER_BLOB,
            EcOperation.JCA,
            EcOperation.JCA_LOOKUP_ERROR,
            EcOperation.JCA_INVALID_KEY,
            EcOperation.PROVIDER_MAPPING,
            EcOperation.XML_INTEROP -> error("Wrong abort/limit group.")
        }
    }

    private fun checkpoint(recipe: EcRecipe): Unit {
        val pair = EcCodecTools.one(EcdsaSignatureCurve.P256)
        val isToXml = recipe.values.first() == "TO_XML"
        val input = if (isToXml) pair.der else pair.raw
        val kind = recipe.values[1]
        val cancellation = CancellationException(EC_ABORT_MARKER)
        val fatal = EcMarkerError()
        when (kind) {
            "CE" -> {
                expectCancellation(cancellation) {
                    EcCodecTools.convert(
                        input = input,
                        curve = EcdsaSignatureCurve.P256,
                        isToXml = isToXml,
                        checkpoint = { EcCodecTools.throwOwned(cancellation) },
                    )
                }
            }
            "ERROR" -> {
                expectError(fatal) {
                    EcCodecTools.convert(
                        input = input,
                        curve = EcdsaSignatureCurve.P256,
                        isToXml = isToXml,
                        checkpoint = { EcCodecTools.throwOwned(fatal) },
                    )
                }
            }
            EC_WRAPPED_CE,
            "WRAPPED_ERROR" -> {
                val outer =
                    IllegalArgumentException(
                        EC_ABORT_MARKER,
                        if (kind == EC_WRAPPED_CE) cancellation else fatal,
                    )
                expectArgument(outer) {
                    EcCodecTools.convert(
                        input = input,
                        curve = EcdsaSignatureCurve.P256,
                        isToXml = isToXml,
                        checkpoint = { EcCodecTools.throwOwned(outer) },
                    )
                }
            }
            else -> {
                error("Unknown fixed callback recipe.")
            }
        }
    }

    private fun nativeGuard(kind: String): Unit {
        val cancellation = CancellationException(EC_ABORT_MARKER)
        val fatal = EcMarkerError()
        when (kind) {
            "DIRECT_CE" -> {
                expectCancellation(cancellation) {
                    nativeCall { EcCodecTools.throwOwned(cancellation) }
                }
            }
            "DIRECT_ERROR" -> {
                expectError(fatal) { nativeCall { EcCodecTools.throwOwned(fatal) } }
            }
            EC_WRAPPED_CE -> {
                expectCancellation(cancellation) {
                    nativeCall {
                        EcCodecTools.throwOwned(
                            IllegalArgumentException(EC_ABORT_MARKER, cancellation),
                        )
                    }
                }
            }
            "WRAPPED_ERROR" -> {
                expectError(fatal) {
                    nativeCall {
                        EcCodecTools.throwOwned(IllegalArgumentException(EC_ABORT_MARKER, fatal))
                    }
                }
            }
            "CYCLE" -> {
                EcCodecTools.rejection(expected = EcdsaFormatRejection.NATIVE_FAILURE) {
                    nativeCall { EcCodecTools.throwOwned(EcCyclicArgument()) }
                }
            }
            "CHAIN65",
            "STRUCTURED" -> {
                nativeSpecial(kind)
            }
            "CHAIN64_CE" -> {
                expectCancellation(cancellation) {
                    nativeCall {
                        EcCodecTools.throwOwned(
                            chain(leaf = cancellation, innerWrappers = EC_CHAIN_BOUNDARY_INNERS),
                        )
                    }
                }
            }
            "PLAIN_ARGUMENT" -> {
                EcCodecTools.rejection(expected = EcdsaFormatRejection.NATIVE_FAILURE) {
                    nativeCall {
                        EcCodecTools.throwOwned(IllegalArgumentException(EC_ABORT_MARKER))
                    }
                }
            }
            else -> {
                error("Unknown fixed native guard recipe.")
            }
        }
    }

    private fun nativeSpecial(kind: String): Unit {
        when (kind) {
            "CHAIN65" -> {
                EcCodecTools.rejection(expected = EcdsaFormatRejection.NATIVE_FAILURE) {
                    nativeCall {
                        EcCodecTools.throwOwned(
                            chain(
                                leaf = RuntimeException(EC_ABORT_MARKER),
                                innerWrappers = EC_CHAIN_EXCESS_INNERS,
                            ),
                        )
                    }
                }
            }
            "STRUCTURED" -> {
                val structured = EcdsaFormatException(EcdsaFormatRejection.OUTPUT_LIMIT)
                expectArgument(structured) {
                    nativeCall {
                        EcCodecTools.throwOwned(
                            IllegalArgumentException(EC_ABORT_MARKER, structured),
                        )
                    }
                }
            }
            else -> {
                error("Unknown fixed native helper recipe.")
            }
        }
    }

    private fun nativeCall(operation: () -> ByteArray): ByteArray =
        ecdsaFormatNative(reason = EcdsaFormatRejection.NATIVE_FAILURE, operation = operation)

    private fun chain(leaf: Throwable, innerWrappers: Int): IllegalArgumentException {
        var current = leaf
        repeat(innerWrappers) { current = RuntimeException(EC_ABORT_MARKER, current) }
        return IllegalArgumentException(EC_ABORT_MARKER, current)
    }

    private fun limitConstructor(recipe: EcRecipe): Unit {
        var isRejected = false
        try {
            if (recipe.values.first() == "INPUT") {
                EcdsaFormatLimits(maxInputBytes = recipe.values[1].toInt())
            } else {
                EcdsaFormatLimits(maxOutputBytes = recipe.values[1].toInt())
            }
        } catch (failure: IllegalArgumentException) {
            check(failure.cause == null)
            isRejected = true
        }
        check(isRejected)
    }

    private fun zero(recipe: EcRecipe): Unit {
        val pair = EcCodecTools.one(EcdsaSignatureCurve.P256)
        var calls = 0
        EcCodecTools.rejection(expected = EcdsaFormatRejection.INPUT_LIMIT) {
            if (recipe.values.single() == "TO_XML") {
                EcdsaSignatureFormat.toXml(
                    der = pair.der,
                    curve = EcdsaSignatureCurve.P256,
                    limits = EcdsaFormatLimits(maxInputBytes = 0, maxOutputBytes = 0),
                    checkpoint = { calls++ },
                )
            } else {
                EcdsaSignatureFormat.toDer(
                    xml = pair.raw,
                    curve = EcdsaSignatureCurve.P256,
                    limits = EcdsaFormatLimits(maxInputBytes = 0, maxOutputBytes = 0),
                    checkpoint = { calls++ },
                )
            }
        }
        check(calls == 0)
    }

    private fun expectCancellation(
        expected: CancellationException,
        operation: () -> ByteArray,
    ): Unit {
        try {
            operation()
        } catch (failure: CancellationException) {
            if (failure !== expected) throw failure
            return
        }
        error("Owned cancellation did not escape unchanged.")
    }

    private fun expectError(expected: EcMarkerError, operation: () -> ByteArray): Unit {
        try {
            operation()
        } catch (failure: EcMarkerError) {
            check(failure === expected)
            return
        }
        error("Owned fatal failure did not escape unchanged.")
    }

    private fun expectArgument(
        expected: IllegalArgumentException,
        operation: () -> ByteArray,
    ): Unit {
        try {
            operation()
        } catch (failure: IllegalArgumentException) {
            if (failure !== expected) throw failure
            return
        }
        error("Owned wrapper did not escape unchanged.")
    }
}

private class EcMarkerError : Error(EC_ABORT_MARKER)

private class EcCyclicArgument : IllegalArgumentException(EC_ABORT_MARKER) {
    override val cause: Throwable
        get() = this
}

private const val EC_ABORT_MARKER: String = "owned-format-control-marker"
// Total nodes: leaf + inner wrappers + one caught IllegalArgumentException.
private const val EC_CHAIN_EXCESS_INNERS: Int = 63
private const val EC_CHAIN_BOUNDARY_INNERS: Int = 62

private const val EC_WRAPPED_CE: String = "WRAPPED_CE"
