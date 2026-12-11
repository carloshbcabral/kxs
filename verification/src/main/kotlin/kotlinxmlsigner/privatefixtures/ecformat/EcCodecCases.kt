package kotlinxmlsigner.privatefixtures.ecformat

import kotlinxmlsigner.internal.signature.EcdsaFormatLimits
import kotlinxmlsigner.internal.signature.EcdsaFormatRejection
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat

internal object EcCodecCases {
    fun run(recipe: EcRecipe): Unit {
        val curve = recipe.curve
        when (recipe.operation) {
            EcOperation.PAIR -> valid(recipe = recipe, curve = checkNotNull(curve))
            EcOperation.INVALID_PAIR -> invalid(recipe = recipe, curve = checkNotNull(curve))
            EcOperation.RAW_LENGTH ->
                EcCodecTools.rejection(expected = checkNotNull(recipe.rejection)) {
                    EcdsaSignatureFormat.toDer(
                        xml = ByteArray(recipe.values.single().toInt()),
                        curve = checkNotNull(curve),
                    )
                }
            EcOperation.DER_BLOB ->
                for (item in EcdsaSignatureCurve.entries) {
                    EcCodecTools.rejection(expected = checkNotNull(recipe.rejection)) {
                        EcdsaSignatureFormat.toXml(
                            der = recipe.values.first().hexToByteArray(),
                            curve = item,
                        )
                    }
                }
            EcOperation.DER_OVERSIZE_MAGNITUDE -> oversized(curve = checkNotNull(curve))
            EcOperation.BUDGET -> budget(recipe = recipe, curve = checkNotNull(curve))
            EcOperation.INPUT_SNAPSHOT -> snapshot(recipe = recipe, curve = checkNotNull(curve))
            EcOperation.OUTPUT_OWNERSHIP -> output(recipe = recipe, curve = checkNotNull(curve))
            EcOperation.CHECKPOINT,
            EcOperation.NATIVE_GUARD,
            EcOperation.LIMIT_CONSTRUCTOR,
            EcOperation.ZERO_LIMIT,
            EcOperation.JCA,
            EcOperation.JCA_LOOKUP_ERROR,
            EcOperation.JCA_INVALID_KEY,
            EcOperation.PROVIDER_MAPPING,
            EcOperation.XML_INTEROP -> error("Wrong codec recipe group.")
        }
    }

    private fun valid(recipe: EcRecipe, curve: EcdsaSignatureCurve): Unit {
        val pair = EcCodecTools.pair(raw = recipe.values.first().hexToByteArray(), curve = curve)
        check(EcdsaSignatureFormat.toXml(der = pair.der, curve = curve).contentEquals(pair.raw))
        check(EcdsaSignatureFormat.toDer(xml = pair.raw, curve = curve).contentEquals(pair.der))
    }

    private fun invalid(recipe: EcRecipe, curve: EcdsaSignatureCurve): Unit {
        val pair = EcCodecTools.pair(raw = recipe.values.first().hexToByteArray(), curve = curve)
        val reason = checkNotNull(recipe.rejection)
        EcCodecTools.rejection(expected = reason) {
            EcdsaSignatureFormat.toXml(der = pair.der, curve = curve)
        }
        EcCodecTools.rejection(expected = reason) {
            EcdsaSignatureFormat.toDer(xml = pair.raw, curve = curve)
        }
    }

    private fun oversized(curve: EcdsaSignatureCurve): Unit {
        val first = ByteArray(curve.componentBytes + 1)
        first[0] = 1
        val der = EcCodecTools.nativeDer(first = first, second = byteArrayOf(1))
        EcCodecTools.rejection(expected = EcdsaFormatRejection.INVALID_COMPONENT) {
            EcdsaSignatureFormat.toXml(der = der, curve = curve)
        }
    }

    private fun budget(recipe: EcRecipe, curve: EcdsaSignatureCurve): Unit {
        val pair = EcCodecTools.one(curve)
        val isToXml = recipe.values[0] == EC_CODEC_TO_XML
        val input = if (isToXml) pair.der else pair.raw
        val expected = if (isToXml) pair.raw else pair.der
        val isInputBelow = recipe.values[1] == "INPUT_BELOW"
        val limits =
            EcdsaFormatLimits(
                maxInputBytes = input.size - if (isInputBelow) 1 else 0,
                maxOutputBytes = expected.size - if (recipe.values[1] == "OUTPUT_BELOW") 1 else 0,
            )
        var calls = 0
        val operation = {
            if (isToXml) {
                EcdsaSignatureFormat.toXml(
                    der = input,
                    curve = curve,
                    limits = limits,
                    checkpoint = { calls++ },
                )
            } else {
                EcdsaSignatureFormat.toDer(
                    xml = input,
                    curve = curve,
                    limits = limits,
                    checkpoint = { calls++ },
                )
            }
        }
        if (recipe.rejection == null) {
            check(operation().contentEquals(expected))
        } else {
            EcCodecTools.rejection(expected = recipe.rejection, operation = operation)
        }
        if (isInputBelow) check(calls == 0)
    }

    private fun snapshot(recipe: EcRecipe, curve: EcdsaSignatureCurve): Unit {
        val pair = EcCodecTools.one(curve)
        val isToXml = recipe.values.single() == EC_CODEC_TO_XML
        val input = (if (isToXml) pair.der else pair.raw).copyOf()
        val before = input.copyOf()
        val expected = if (isToXml) pair.raw else pair.der
        var calls = 0
        val output =
            EcCodecTools.convert(
                input = input,
                curve = curve,
                isToXml = isToXml,
                checkpoint = { if (calls++ == 0) input.fill(0) },
            )
        check(calls > 0 && !input.contentEquals(before))
        check(output.contentEquals(expected))
        check(
            EcCodecTools.convert(input = before, curve = curve, isToXml = isToXml)
                .contentEquals(expected),
        )
    }

    private fun output(recipe: EcRecipe, curve: EcdsaSignatureCurve): Unit {
        val pair = EcCodecTools.one(curve)
        val isToXml = recipe.values.single() == EC_CODEC_TO_XML
        val input = if (isToXml) pair.der else pair.raw
        val before = input.copyOf()
        val expected = (if (isToXml) pair.raw else pair.der).copyOf()
        val first = EcCodecTools.convert(input = input, curve = curve, isToXml = isToXml)
        check(first.contentEquals(expected))
        first.fill(0)
        check(!first.contentEquals(expected) && input.contentEquals(before))
        val second = EcCodecTools.convert(input = input, curve = curve, isToXml = isToXml)
        check(second !== first && second.contentEquals(expected))
    }
}

private const val EC_CODEC_TO_XML: String = "TO_XML"
