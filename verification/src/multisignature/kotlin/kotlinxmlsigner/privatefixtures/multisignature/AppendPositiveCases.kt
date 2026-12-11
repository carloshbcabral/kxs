package kotlinxmlsigner.privatefixtures.multisignature

internal class AppendPositiveCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        appendRecipes().forEachIndexed { index, recipe ->
            positive("P" + (index + 1).toString().padStart(2, '0'), appendInput(), recipe)
        }
        for ((id, old) in listOf("P11" to "A03", "P12" to "A11", "P13" to "A19")) {
            positive(id, appendInput(old), appendRecipes().first())
        }
        positive(
            id = "P14",
            input = appendInput("A22"),
            recipe = appendRecipes().first(),
            targets = listOf("B"),
        )
    }

    private suspend fun positive(
        id: String,
        input: AppendInput,
        recipe: AppendRecipe,
        targets: List<String> = input.targets,
    ): Unit =
        fixture.row(id) {
            val request = fixture.request(input, recipe, targets)
            val created = appendCreated(fixture.append(request))
            val document = fixture.document(created, input, signer(recipe, targets))
            appendBothValid(fixture, document)
            fixture.save(id, document)
            listOf(
                "OLD_SELECTED_VALID=true",
                "NEW_SELECTED_VALID=true",
                "ALL_REFERENCES_VALID=true",
                "OLD_SIGNED_INFO_PRESERVED=true",
                "OLD_SIGNATURE_VALUE_PRESERVED=true",
                "NO_UNION=true",
            )
        }

    private fun signer(recipe: AppendRecipe, targets: List<String>): AppendSigner =
        AppendSigner(
            role = recipe.role,
            key = fixture.key(recipe.role).public,
            algorithm = recipe.algorithm,
            targets = targets.toList(),
            slot = AppendTotals.NEW_SLOT,
        )
}

internal suspend fun appendBothValid(fixture: AppendFixture, document: AppendDocument): Unit {
    for (signer in listOf(document.oldSigner, document.newSigner)) {
        appendValid(
            fixture.verify(appendVerification(document.xml, signer)),
            signer.targets,
        )
    }
}

internal fun appendNewSigner(
    fixture: AppendFixture,
    targets: List<String> = listOf("A", "B"),
): AppendSigner =
    AppendSigner(
        role = APPEND_NEW_RSA,
        key = fixture.key(APPEND_NEW_RSA).public,
        algorithm = appendRecipes().first().algorithm,
        targets = targets.toList(),
        slot = AppendTotals.NEW_SLOT,
    )
