package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits

internal class MultiGuardRunner(private val fixture: MultiFixture) {
    suspend fun reject(
        id: String,
        expected: String,
        configuration: MultiGuardConfiguration = MultiGuardConfiguration(),
    ): Unit =
        fixture.row(id) {
            val key = MultiPrivateProbe()
            val selected =
                XmlSignatureCreator(
                    signatureLimits = configuration.limits,
                    referenceLimits = configuration.references,
                    workerDispatcher = fixture.worker,
                )
            val options =
                XmlSameDocumentSignatureOptions(
                    targets = configuration.targets,
                    maximumTargets = configuration.maximumTargets,
                )
            val creation =
                MultiCreationConfiguration(creator = selected, policy = configuration.policy)
            multiCreationFailure(
                fixture.create(
                    xml = fixture.text(configuration.asset),
                    options = options,
                    configuration = creation,
                    privateKey = key,
                ),
                expected,
            )
            check(key.algorithmReads.get() == 0 && key.exportReads.get() == 0)
            listOf(
                expected,
                "PRIVATE_READS=${key.algorithmReads.get()}",
                "EXPORT_READS=${key.exportReads.get()}",
                "CREATED_XML=false",
            )
        }
}

internal data class MultiGuardConfiguration(
    val asset: String = MULTI_DEFAULT_ASSET,
    val targets: List<XmlSameDocumentReferenceTarget> = listOf(multiTarget("A"), multiTarget("B")),
    val limits: XmlSignatureLimits = XmlSignatureLimits(),
    val references: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    val policy: XmlSignatureIdPolicy = multiIdPolicy(),
    val maximumTargets: Int = 16,
)
