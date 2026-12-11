package kotlinxmlsigner.detachedandroid

import kotlinxmlsigner.privatefixtures.detached.DetachedRecord
import org.json.JSONObject

/** Exact measured private metadata/cancellation witnesses shared by host and Android. */
internal fun checkDetachedPrivateWorker(details: List<String>): Unit {
    check(
        details ==
            listOf(
                "ENTRY_MAIN=true",
                "PRIVATE_METADATA_WORKER=true",
                "RESUMED_MAIN=true",
                "PRIVATE_READS=1",
                "EXPORT_READS=0",
                "SAME_CANCELLATION=true",
            ),
    )
}

/** Predeclared matrix and actual host baseline are separate mandatory bound inputs. */
internal class AndroidDetachedExpectations(assets: AndroidDetachedAssets) {
    private val rows: Map<String, JSONObject> = matrix(assets)
    private val host: Map<String, List<String>> = hostRows(assets)

    fun assertExpected(row: DetachedRecord): Unit {
        val planned = checkNotNull(rows[row.id])
        val expected = if (row.id == OPAQUE_ID) planned.getJSONObject("android") else planned
        check(expected.getString(EXPECTED_STATUS) == "PASS")
        check(row.observation == expected.getString("observation"))
        check(row.operations == expected.getInt(OPERATION_FIELD))
        check(row.resolverCalls == expected.getInt("resolverCalls"))
        check(row.deliveries == expected.getInt("deliveries"))
        checkMatrixDetails(planned, row.details)
        if (row.id == "DD185") checkDetachedPrivateWorker(row.details)
        when (row.id) {
            "DD190" -> checkMain(row)
            "DD191" -> check(row.details == listOf("ANDROID_MAIN", "CANCELLED=true", "HEARTBEAT=1"))
            OPAQUE_ID -> check(row.details.isEmpty())
            else -> check(row.details.joinToString("|") == checkNotNull(host[row.id])[DETAILS])
        }
    }

    private fun checkMain(row: DetachedRecord): Unit {
        check(row.details.size == MAIN_DETAILS)
        check(
            row.details.take(MAIN_DETAILS - 1) ==
                listOf("ANDROID_MAIN", "ENTRY_MAIN=true", "RESUMED_MAIN=true"),
        )
        check(row.details.last().matches(Regex("PUBLIC_READS=[1-9][0-9]*")))
    }

    private fun matrix(assets: AndroidDetachedAssets): Map<String, JSONObject> {
        val root = JSONObject(assets.text("detached/matrix.json"))
        check(root.getString("schema") == "kxs-detached-predeclared-matrix-v1")
        check(root.getString("id") == "detached-public192-v1")
        check(root.getString("executionState") == "NOT_EXECUTED")
        val source = root.getJSONArray("sharedRows")
        check(source.length() == CASES)
        checkAccounting(root)
        val result = linkedMapOf<String, JSONObject>()
        for (index in 0 until CASES) {
            val row = source.getJSONObject(index)
            val id = caseId(index + 1)
            check(row.getString("id") == id && result.put(id, row) == null)
            check(
                row.getString(EXPECTED_STATUS) == if (id == OPAQUE_ID) "NOT_EXECUTED" else "PASS",
            )
        }
        return result
    }

    private fun hostRows(assets: AndroidDetachedAssets): Map<String, List<String>> {
        val lines =
            assets
                .text("detached/host-observations.tsv")
                .lineSequence()
                .filter { it.isNotEmpty() }
                .toList()
        check(lines.size == CASES)
        val result = linkedMapOf<String, List<String>>()
        for ((index, line) in lines.withIndex()) {
            val fields = line.split('\t')
            val id = caseId(index + 1)
            val expected = checkNotNull(rows[id])
            check(fields.size == FIELDS && fields[0] == id && result.put(id, fields) == null)
            check(fields[1] == expected.getString(EXPECTED_STATUS))
            check(fields[2] == expected.getString("observation"))
            check(fields[OPERATIONS].toInt() == expected.getInt(OPERATION_FIELD))
            check(fields[CALLS].toInt() == expected.getInt("resolverCalls"))
            check(fields[DELIVERIES].toInt() == expected.getInt("deliveries"))
            checkMatrixDetails(expected, fields[DETAILS].split('|'))
            if (id == "DD185") checkDetachedPrivateWorker(fields[DETAILS].split('|'))
        }
        return result
    }

    private fun checkMatrixDetails(planned: JSONObject, details: List<String>): Unit {
        if (planned.has("expectedDetails")) {
            val expected = planned.getJSONArray("expectedDetails")
            check(details == List(expected.length()) { expected.getString(it) })
        }
    }

    private fun checkAccounting(root: JSONObject): Unit {
        val accounting = root.getJSONObject("operationAccounting")
        check(accounting.getInt("signatureOperationsHost") == HOST_OPERATIONS)
        check(accounting.getInt("signatureOperationsAndroid") == ANDROID_OPERATIONS)
        check(accounting.getInt(CONSTRUCTOR_CHECKS) == EXPECTED_CONSTRUCTOR_CHECKS)
        check(accounting.getBoolean("constructorChecksExcludedFromSignatureOperations"))
        check(accounting.getBoolean("implicitConfigurationConstructionNotCounted"))
        val source = root.getJSONArray("sharedRows")
        var totalOperations = 0
        var totalConstructors = 0
        for (index in 0 until CASES) {
            val row = source.getJSONObject(index)
            val constructors = row.getInt(CONSTRUCTOR_CHECKS)
            check(
                constructors ==
                    if (row.getString("id") == "DD170") EXPECTED_CONSTRUCTOR_CHECKS else 0,
            )
            totalOperations += row.getInt(OPERATION_FIELD)
            totalConstructors += constructors
            if (row.has("atomicProbes")) checkAtomic(row)
        }
        check(totalOperations == HOST_OPERATIONS)
        check(totalConstructors == EXPECTED_CONSTRUCTOR_CHECKS)
    }

    private fun checkAtomic(row: JSONObject): Unit {
        val probes = row.getJSONArray("atomicProbes")
        val values = List(probes.length()) { probes.getJSONObject(it) }
        check(values.count { it.getString("kind") != "CONSTRUCTOR" } == row.getInt(OPERATION_FIELD))
        check(
            values.count { it.getString("kind") == "CONSTRUCTOR" } ==
                row.getInt(CONSTRUCTOR_CHECKS),
        )
        val details = values.map { it.getString("id") + "=" + it.getString("expected") }
        checkMatrixDetails(row, details)
    }

    private fun caseId(number: Int): String = "DD" + number.toString().padStart(ID_WIDTH, '0')

    private companion object {
        const val EXPECTED_STATUS: String = "expectedStatus"
        const val OPERATION_FIELD: String = "operations"
        const val CASES: Int = 192
        const val OPAQUE_ID: String = "DD192"
        const val FIELDS: Int = 7
        const val OPERATIONS: Int = 3
        const val CALLS: Int = 4
        const val DELIVERIES: Int = 5
        const val DETAILS: Int = 6
        const val MAIN_DETAILS: Int = 4
        const val ID_WIDTH: Int = 3
        const val HOST_OPERATIONS: Int = 290
        const val ANDROID_OPERATIONS: Int = 292
        const val CONSTRUCTOR_CHECKS: String = "explicitConstructorChecks"
        const val EXPECTED_CONSTRUCTOR_CHECKS: Int = 3
    }
}
