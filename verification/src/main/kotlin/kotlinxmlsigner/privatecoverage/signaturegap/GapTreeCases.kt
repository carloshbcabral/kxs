package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureRejection

private const val TREE_TEXT_QUOTA = 4
private const val TREE_SIGNATURE_NAME = "Signature"

internal suspend fun GapSuite.treeCases() {
    treeChildCases()
    treeDescriptorCases()
}

private suspend fun GapSuite.treeChildCases() {
    case("SG012") {
        val tree =
            tree(
                """<ds:Signature xmlns:ds="$GAP_DS"> \t\r\n<ds:A/><!--c--><?p d?><ds:B/></ds:Signature>"""
                    .replace(oldValue = "\\t", newValue = "\t")
                    .replace(oldValue = "\\r", newValue = "\r")
                    .replace(oldValue = "\\n", newValue = "\n"),
            )
        val keys = tree.elements(tree.snapshot.rootKey)
        check(keys.size == 2 && tree.isElement(keys[0], "A") && tree.isElement(keys[1], "B"))
    }
    case("SG013") {
        val tree = tree("""<ds:Signature xmlns:ds="$GAP_DS">x<ds:A/></ds:Signature>""")
        expectShape(SignatureRejection.STRUCTURE) { tree.elements(tree.snapshot.rootKey) }
    }
    case("SG014") {
        val tree =
            tree(
                """<ds:SignatureValue xmlns:ds="$GAP_DS">A<!--c-->A<?p d?>==</ds:SignatureValue>""",
            )
        val text = tree.text(tree.snapshot.rootKey, TREE_TEXT_QUOTA)
        check(text == "AA==")
        check(
            SignatureBase64.decode(
                    lexical = text,
                    maximumLexicalCharacters = TREE_TEXT_QUOTA,
                    maximumDecodedBytes = 1,
                    checkpoint = checkpoint,
                )
                .contentEquals(byteArrayOf(0)),
        )
    }
    case("SG015") {
        val tree = tree("""<ds:SignatureValue xmlns:ds="$GAP_DS"><x/></ds:SignatureValue>""")
        expectShape(SignatureRejection.STRUCTURE) {
            tree.text(tree.snapshot.rootKey, TREE_TEXT_QUOTA)
        }
    }
}

private suspend fun GapSuite.treeDescriptorCases() {
    case("SG016") {
        val tree = tree("""<x:Signature xmlns:x="urn:foreign"/>""")
        expectShape(SignatureRejection.STRUCTURE) {
            tree.element(tree.snapshot.rootKey, TREE_SIGNATURE_NAME)
        }
    }
    case("SG017") {
        val tree = tree("""<ds:SignedInfo xmlns:ds="$GAP_DS"/>""")
        expectShape(SignatureRejection.STRUCTURE) {
            tree.element(tree.snapshot.rootKey, TREE_SIGNATURE_NAME)
        }
    }
    case("SG018") {
        val tree = tree("""<ds:Signature xmlns:ds="$GAP_DS">text</ds:Signature>""")
        val textKey = tree.snapshot.recordAtOrdinal(tree.snapshot.rootKey.ordinal + 1).key
        check(!tree.isElement(textKey, TREE_SIGNATURE_NAME))
    }
    case("SG019") {
        val tree = tree("""<ds:Signature xmlns:ds="$GAP_DS" Id="p:x"/>""")
        expectShape(SignatureRejection.STRUCTURE) {
            tree.attributes(tree.snapshot.rootKey, setOf("Id"))
        }
    }
    case("SG020") {
        val tree = tree("""<ds:SignatureValue xmlns:ds="$GAP_DS">AAAAA</ds:SignatureValue>""")
        expectShape(SignatureRejection.VALUE_LIMIT) {
            tree.text(tree.snapshot.rootKey, TREE_TEXT_QUOTA)
        }
    }
}
