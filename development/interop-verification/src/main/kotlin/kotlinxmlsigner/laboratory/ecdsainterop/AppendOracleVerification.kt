package kotlinxmlsigner.laboratory.ecdsainterop

import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64
import org.apache.xml.security.signature.XMLSignature
import org.w3c.dom.Document

private const val APPEND_REFERENCE_WARNINGS: Int = 6
private const val APPEND_SIGNATURE_WARNINGS: Int = 1

internal fun appendOracleObservation(
    capture: AppendOracleCapture,
    scenario: String,
    selected: Int,
    publicKeys: Map<String, ByteArray>,
): AppendOracleFacts {
    val document = parseXml(capture.files.getValue(APPEND_XML))
    val targets = appendShape(document, capture.recipe)
    appendOracleMutation(document = document, scenario = scenario)
    val elements = document.documentElement.children().drop(1)
    val signer = capture.recipe.signers[selected]
    val signature = XMLSignature(elements[selected], "", true)
    val resolver =
        AppendOracleResolver(
            signer.targets.zip(targets[selected]).associate { (id, target) -> "#$id" to target },
        )
    signature.addResourceResolver(resolver)
    val key =
        appendSelectedKey(
            capture = capture,
            scenario = scenario,
            selected = selected,
            publicKeys = publicKeys,
        )
    val facts =
        appendNative(
            signature = signature,
            key = key,
            signer = signer,
            isBadSignature = appendIsBadSignature(capture.recipe, scenario, selected),
            changedTarget = appendChangedTarget(scenario),
        )
    val old = XMLSignature(elements.first(), "", true)
    val isOldInfoPreserved =
        multiHash(old.signedInfo.canonicalizedOctetStream) == capture.golden.signedInfoHash
    val isOldValuePreserved = multiHash(old.signatureValue) == capture.golden.signatureValueHash
    check(isOldInfoPreserved == (scenario != APPEND_OLD_TAMPER) && isOldValuePreserved) {
        "APPEND_OLD_PRESERVATION"
    }
    val expectedDeliveries =
        signer.targets.size *
            (if (appendIsBadSignature(capture.recipe, scenario, selected)) 2 else 3)
    check(resolver.rejections == 0 && resolver.deliveries == expectedDeliveries) {
        "APPEND_RESOLVER_DELIVERIES"
    }
    val metadata =
        appendObservationMetadata(
            capture = capture,
            scenario = scenario,
            selected = selected,
            signer = signer,
        )
    return facts.copy(
        fields =
            metadata +
                facts.fields +
                listOf(
                    isOldInfoPreserved.toString(),
                    isOldValuePreserved.toString(),
                    resolver.deliveries.toString(),
                ),
        deliveries = resolver.deliveries,
    )
}

private fun appendObservationMetadata(
    capture: AppendOracleCapture,
    scenario: String,
    selected: Int,
    signer: AppendOracleSigner,
): List<String> =
    listOf(
        capture.recipe.id,
        scenario,
        selected.toString(),
        (selected + 1).toString(),
        signer.role,
        signer.method,
        signer.targets.joinToString(",") { "#$it" },
        multiHash(capture.files.getValue(APPEND_XML)),
        multiHash(capture.files.getValue(APPEND_OLD_KEY)),
        multiHash(capture.files.getValue(APPEND_NEW_KEY)),
        multiHash(capture.files.getValue(APPEND_TARGETS)),
    )

private fun appendSelectedKey(
    capture: AppendOracleCapture,
    scenario: String,
    selected: Int,
    publicKeys: Map<String, ByteArray>,
): PublicKey {
    val signer = capture.recipe.signers[selected]
    val rsaSlot = if (capture.recipe.signers.first().role == APPEND_RSA_ONE) 0 else 1
    val isWrong = scenario == APPEND_WRONG_RSA && selected == rsaSlot
    val role =
        if (isWrong) {
            if (signer.role == APPEND_RSA_ONE) APPEND_RSA_TWO else APPEND_RSA_ONE
        } else if (signer.role == "ANDROID_KEYSTORE") {
            APPEND_RSA_ONE
        } else {
            signer.role
        }
    val bytes =
        if (isWrong) {
            publicKeys.getValue(role)
        } else {
            capture.files.getValue(
                if (selected == 0) APPEND_OLD_KEY else APPEND_NEW_KEY,
            )
        }
    return multiKey(bytes, role)
}

private fun appendIsBadSignature(
    recipe: AppendOracleRecipe,
    scenario: String,
    selected: Int,
): Boolean {
    val rsaSlot = if (recipe.signers.first().role == APPEND_RSA_ONE) 0 else 1
    return (scenario == APPEND_OLD_TAMPER && selected == 0) ||
        (scenario == APPEND_NEW_TAMPER && selected == 1) ||
        (scenario == APPEND_WRONG_RSA && selected == rsaSlot)
}

private fun appendChangedTarget(scenario: String): String? =
    when (scenario) {
        APPEND_A_TAMPER -> "A"
        APPEND_B_TAMPER -> "B"
        else -> null
    }

private fun appendOracleMutation(document: Document, scenario: String): Unit {
    require(scenario in APPEND_SCENARIOS) { "APPEND_SCENARIO" }
    val changedTarget = appendChangedTarget(scenario)
    if (changedTarget != null) {
        val target = document.getElementById(changedTarget)
        checkNotNull(target).appendChild(document.createTextNode("oracle-mutated-target"))
    }
    if (scenario in listOf(APPEND_OLD_TAMPER, APPEND_NEW_TAMPER)) {
        val selected = if (scenario == APPEND_OLD_TAMPER) 1 else 2
        val info =
            document.documentElement
                .children()[selected]
                .child(namespace = DS, local = "SignedInfo")
        check(!info.hasAttributeNS(null, "Id"))
        info.setAttributeNS(null, "Id", "oracle-mutated-signedinfo")
    }
}

private fun appendNative(
    signature: XMLSignature,
    key: PublicKey,
    signer: AppendOracleSigner,
    isBadSignature: Boolean,
    changedTarget: String?,
): AppendOracleFacts {
    val info = signature.signedInfo
    check(info.length == signer.targets.size) { "APPEND_NATIVE_REFERENCE_COUNT" }
    val canonical = info.canonicalizedOctetStream
    val algorithm = info.signatureAlgorithm
    algorithm.initVerify(key)
    algorithm.update(canonical)
    val isSignatureValid = algorithm.verify(signature.signatureValue)
    val references = signer.targets.indices.map { info.item(it).verify() }
    val expectedDigests =
        signer.targets.indices.map { Base64.getEncoder().encodeToString(info.item(it).digestValue) }
    val actualDigests =
        signer.targets.indices.map { index ->
            Base64.getEncoder()
                .encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(info.item(index).referencedBytes),
                )
        }
    val isFullValid = signature.checkSignatureValue(key)
    val expectedReferences = signer.targets.map { it != changedTarget }
    check(
        isSignatureValid == !isBadSignature &&
            references == expectedReferences &&
            isFullValid == (!isBadSignature && expectedReferences.all { it }),
    ) {
        "APPEND_NATIVE_BOOLEAN"
    }
    check(references == expectedDigests.indices.map { expectedDigests[it] == actualDigests[it] }) {
        "APPEND_NATIVE_DIGEST_CORRELATION"
    }
    val warnings =
        references.count { !it } * APPEND_REFERENCE_WARNINGS +
            if (isBadSignature) APPEND_SIGNATURE_WARNINGS else 0
    return AppendOracleFacts(
        fields =
            listOf(
                isSignatureValid.toString(),
                references.joinToString(","),
                isFullValid.toString(),
                expectedDigests.joinToString(","),
                actualDigests.joinToString(","),
                multiHash(canonical),
                multiHash(signature.signatureValue),
            ),
        booleans = references.size + 2,
        warnings = warnings,
        deliveries = 0,
    )
}

internal fun appendTargetSwapControl(capture: AppendOracleCapture): Unit {
    val document = parseXml(capture.files.getValue(APPEND_XML))
    appendShape(document, capture.recipe)
    val body = document.documentElement.children().first()
    val children = body.children()
    body.insertBefore(children[1], children[0])
    var isRejected = false
    try {
        appendShape(document, capture.recipe)
    } catch (failure: IllegalArgumentException) {
        isRejected = failure.message == "APPEND_TARGET_LOCATION"
    }
    check(isRejected) { "APPEND_TARGET_SWAP_CONTROL" }
}
