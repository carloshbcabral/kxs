package kotlinxmlsigner.privatefixtures.detached

internal class DetachedPositiveCases(private val fixture: DetachedFixture) {
    suspend fun run(): Unit {
        for (recipe in detachedRecipes()) {
            val pair = fixture.keys(recipe.key)
            for (body in DetachedBody.entries) {
                val bytes = fixture.content(body)
                val created =
                    fixture.create(pair = pair, content = bytes, algorithm = recipe.algorithm)
                val probe = fixture.verify(xml = created.xml, key = pair.public, content = bytes)
                detachedValid(probe = probe, content = bytes)
                val number = fixture.originals.size + 1
                fixture.originals.add(
                    DetachedOriginal(
                        xml = created.xml,
                        content = bytes.copyOf(),
                        referenceUri = DETACHED_URI,
                        pair = pair,
                    ),
                )
                fixture.capture(
                    DetachedCapture(
                        id = detachedId(number),
                        xml = created.xml,
                        publicKey = pair.public,
                        referenceUri = DETACHED_URI,
                        content = bytes.copyOf(),
                    ),
                )
                fixture.done(
                    number = number,
                    observation = "ORIGINAL_VALID",
                    operations = 2,
                    probes = listOf(probe),
                )
            }
        }
        check(fixture.originals.size == DETACHED_ORIGINALS)
        resourceMutations()
        signatureMutations()
    }

    private suspend fun resourceMutations() {
        for ((index, original) in fixture.originals.withIndex()) {
            val probe =
                fixture.verify(
                    xml = original.xml,
                    key = original.pair.public,
                    content = detachedMutation(original.content),
                )
            detachedInvalid(probe = probe, signatureIsValid = true)
            fixture.done(
                number = DETACHED_ORIGINALS + index + 1,
                observation = "RESOURCE_DIGEST_INVALID",
                probes = listOf(probe),
            )
        }
    }

    private suspend fun signatureMutations() {
        for ((index, original) in fixture.originals.withIndex()) {
            val changed =
                original.xml.replace(
                    oldValue = "<kxsds:SignedInfo>",
                    newValue = "<kxsds:SignedInfo Id=\"modified-signedinfo\">",
                )
            check(changed != original.xml)
            val probe =
                fixture.verify(
                    xml = changed,
                    key = original.pair.public,
                    content = original.content,
                )
            detachedInvalid(probe = probe, signatureIsValid = false)
            fixture.done(
                number = SIGNED_INFO_OFFSET + index + 1,
                observation = "SIGNED_INFO_SIGNATURE_INVALID",
                probes = listOf(probe),
            )
        }
    }

    private companion object {
        const val SIGNED_INFO_OFFSET: Int = 80
    }
}
