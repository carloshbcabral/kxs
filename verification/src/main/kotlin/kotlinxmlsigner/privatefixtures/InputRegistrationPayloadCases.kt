package kotlinxmlsigner.privatefixtures

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlOwningSignatureExclusion
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureIdPolicy

private const val INPUT_REGISTRATION_OVERFLOW: Int = 3

internal fun inputRegistrationCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC012") {
            val accepted =
                XmlSignatureIdPolicy(listOf(inputName(), inputName()), maximumRegistrations = 2)
            check(accepted.registrations.size == 2)
            check(
                XmlSignatureIdPolicy(emptyList(), maximumRegistrations = 0).registrations.isEmpty(),
            )
            expectIllegalArgument {
                XmlSignatureIdPolicy(
                    SizeOnlyList(INPUT_REGISTRATION_OVERFLOW),
                    maximumRegistrations = 2,
                )
            }
        },
        ConstructorCase("IC013") {
            expectIllegalArgument {
                XmlSignatureIdPolicy(UninspectableList(), maximumRegistrations = -1)
            }
        },
        ConstructorCase("IC014") {
            val source = mutableListOf(inputName())
            val policy = XmlSignatureIdPolicy(source)
            source[0] = XmlExpandedName(namespaceUri = "urn:other", localName = "other")
            source.clear()
            check(policy.registrations == listOf(inputName()))
            requireUnmodifiable(policy.registrations)
        },
        ConstructorCase("IC015") {
            val ordered =
                listOf(
                    inputName(),
                    XmlExpandedName(namespaceUri = "", localName = "Id"),
                    inputName(),
                )
            check(XmlSignatureIdPolicy(ordered).registrations == ordered)
            check(XmlSignatureIdPolicy().isXmlIdProcessing)
            check(!XmlSignatureIdPolicy(ordered, isXmlIdProcessing = false).isXmlIdProcessing)
        },
    )

internal fun inputPayloadCases(): List<ConstructorCase> =
    listOf(
        ConstructorCase("IC016") {
            check(XmlPayloadRequirement(inputRoot()).referenceIndex == 0)
            val explicit =
                XmlPayloadRequirement(
                    location = inputRoot(),
                    referenceIndex = 2,
                    comments = XmlPayloadComments.REQUIRE,
                    owningSignatureExclusion = XmlOwningSignatureExclusion.FORBID,
                )
            check(explicit.referenceIndex == 2)
            check(explicit.comments == XmlPayloadComments.REQUIRE)
            check(explicit.owningSignatureExclusion == XmlOwningSignatureExclusion.FORBID)
            expectIllegalArgument { XmlPayloadRequirement(inputRoot(), referenceIndex = -1) }
        },
        ConstructorCase("IC017") {
            val binding = inputBinding()
            val exact =
                XmlPayloadRequirement(
                    inputRoot(),
                    requiredNamespaceBindings = listOf(binding, binding),
                    maximumNamespaceBindings = 2,
                )
            check(exact.requiredNamespaceBindings == listOf(binding, binding))
            check(
                XmlPayloadRequirement(inputRoot(), maximumNamespaceBindings = 0)
                    .requiredNamespaceBindings
                    .isEmpty(),
            )
            expectIllegalArgument {
                XmlPayloadRequirement(
                    inputRoot(),
                    requiredNamespaceBindings = SizeOnlyList(INPUT_REGISTRATION_OVERFLOW),
                    maximumNamespaceBindings = 2,
                )
            }
        },
        ConstructorCase("IC018") {
            expectIllegalArgument {
                XmlPayloadRequirement(
                    inputRoot(),
                    requiredNamespaceBindings = UninspectableList(),
                    maximumNamespaceBindings = -1,
                )
            }
        },
        inputPayloadOwnershipCase(),
    )

private fun inputPayloadOwnershipCase(): ConstructorCase =
    ConstructorCase("IC019") {
        val original = inputBinding()
        val source = mutableListOf(original)
        val requirement = XmlPayloadRequirement(inputRoot(), requiredNamespaceBindings = source)
        source[0] =
            XmlRequiredNamespaceBinding(
                at = inputRoot(),
                prefix = "other",
                expectedNamespaceUri = "urn:other",
            )
        source.clear()
        check(requirement.requiredNamespaceBindings == listOf(original))
        check(original.prefix == "p" && original.expectedNamespaceUri == "urn:bound")
        requireUnmodifiable(requirement.requiredNamespaceBindings)
    }

internal fun inputBinding(): XmlRequiredNamespaceBinding =
    XmlRequiredNamespaceBinding(at = inputRoot(), prefix = "p", expectedNamespaceUri = "urn:bound")
