package com.nexorlab.nexcfscanner

import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import org.json.JSONObject

internal class NativeScanManager {

    companion object {
        private const val MAX_TARGETS = 50_000
        private const val MAX_CONCURRENCY = 20
        private const val MAX_ACTIVE_SCANS = 1
        private const val MAX_STORED_SCANS = 20
        private const val PAGE_SIZE = 500
        private const val MAX_WORKERS = 20

        private val WORKER_IDS = AtomicInteger(0)

        private val ACTIVE_STATUSES = setOf(
            "running",
            "pausing",
            "paused"
        )
    }

    private class ScanRecord(
        val id: String,
        val targets: List<NativeProbeTarget>,
        val plan: JSObject,
        val concurrency: Int,
        val timeoutMs: Int,
        val createdAt: Long
    ) {
        val lock = ReentrantLock()
        val changed = lock.newCondition()

        val results = ArrayList<JSObject>()
        val activeSockets = ConcurrentHashMap.newKeySet<Socket>()

        var status = "running"
        var nextIndex = 0

        var active = 0
        var completed = 0
        var successful = 0
        var failed = 0
        var cancelled = 0

        var updatedAt = createdAt
    }

    private val registryLock = Any()

    private val scans =
        LinkedHashMap<String, ScanRecord>()

    private val executor = Executors.newFixedThreadPool(
        MAX_WORKERS
    ) { runnable ->
        Thread(
            runnable,
            "NexCFScanner-Worker-${WORKER_IDS.incrementAndGet()}"
        ).apply {
            isDaemon = true
        }
    }

    fun createScan(
        targets: List<NativeProbeTarget>,
        plan: JSObject,
        concurrency: Int,
        timeoutMs: Int
    ): JSObject {

        require(targets.isNotEmpty()) {
            "No valid scan targets"
        }

        require(targets.size <= MAX_TARGETS) {
            "Scan exceeds the maximum of $MAX_TARGETS targets"
        }

        require(concurrency in 1..MAX_CONCURRENCY) {
            "Concurrency must be between 1 and $MAX_CONCURRENCY"
        }

        require(timeoutMs in 1_000..30_000) {
            "Invalid timeout"
        }

        val record = synchronized(registryLock) {

            val activeCount = scans.values.count { scan ->
                scan.lock.withLock {
                    scan.status in ACTIVE_STATUSES
                }
            }

            require(activeCount < MAX_ACTIVE_SCANS) {
                "Maximum number of active scans reached"
            }

            makeScanRoomLocked()

            val now = System.currentTimeMillis()

            ScanRecord(
                id = UUID.randomUUID().toString(),
                targets = targets,
                plan = plan,
                concurrency = concurrency,
                timeoutMs = timeoutMs,
                createdAt = now
            ).also { scans[it.id] = it }
        }

        val workerCount = minOf(
            concurrency,
            targets.size
        )

        repeat(workerCount) {
            executor.execute {
                runWorker(record)
            }
        }

        return record.lock.withLock {
            JSObject().apply {
                put("id", record.id)
                put("status", record.status)
                put("createdAt", record.createdAt)
                put("plan", record.plan)
                put("snapshot", snapshotLocked(record))
            }
        }
    }

    private fun makeScanRoomLocked() {
        if (scans.size < MAX_STORED_SCANS) return

        val iterator = scans.entries.iterator()

        while (
            scans.size >= MAX_STORED_SCANS &&
            iterator.hasNext()
        ) {
            val scan = iterator.next().value

            val removable = scan.lock.withLock {
                (scan.status == "completed" ||
                    scan.status == "cancelled") &&
                    scan.active == 0
            }

            if (removable) {
                iterator.remove()
            }
        }

        check(scans.size < MAX_STORED_SCANS) {
            "Scan history is full"
        }
    }

    private fun findScan(scanId: String): ScanRecord {
        return synchronized(registryLock) {
            scans[scanId]
                ?: throw IllegalArgumentException("Scan not found")
        }
    }

    private fun takeNextTarget(
        record: ScanRecord
    ): NativeProbeTarget? {

        return record.lock.withLock {

            while (
                record.status == "paused" ||
                record.status == "pausing"
            ) {
                try {
                    record.changed.await()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return@withLock null
                }
            }

            if (record.status != "running") {
                return@withLock null
            }

            if (record.nextIndex >= record.targets.size) {
                if (record.active == 0) {
                    record.status = "completed"
                    record.updatedAt = System.currentTimeMillis()
                }

                record.changed.signalAll()
                return@withLock null
            }

            val target = record.targets[record.nextIndex]

            record.nextIndex++
            record.active++
            record.updatedAt = System.currentTimeMillis()

            target
        }
    }

    private fun runWorker(record: ScanRecord) {

        while (!Thread.currentThread().isInterrupted) {

            val target = takeNextTarget(record) ?: return

            val openedSocket = AtomicReference<Socket?>(null)

            val result = try {
                NativeProbe.execute(
                    target = target,
                    timeoutMs = record.timeoutMs,
                    isCancelled = {
                        record.lock.withLock {
                            record.status == "cancelled"
                        }
                    },
                    onSocketOpened = { socket ->
                        openedSocket.set(socket)
                        record.activeSockets.add(socket)
                    }
                )
            } catch (error: Exception) {
                NativeProbeResult(
                    ip = target.ip,
                    port = target.port,
                    servername = target.servername,
                    status = if (error is IllegalArgumentException) {
                        "invalid_input"
                    } else {
                        "probe_error"
                    },
                    tcpMs = null,
                    tlsMs = null,
                    totalMs = 0.0,
                    tlsVersion = null,
                    authorized = null,
                    error = error.message ?: error.javaClass.simpleName
                )
            }

            val enrichedResult = result.copy(
                countryCode = NativeGeoIp.lookupCountryCode(result.ip)
            )

            record.lock.withLock {

                openedSocket.getAndSet(null)?.let {
                    record.activeSockets.remove(it)
                }

                record.results.add(enrichedResult.toJsObject())

                record.completed++

                when (result.status) {
                    "success" -> record.successful++
                    "cancelled" -> record.cancelled++
                    else -> record.failed++
                }

                record.active = (
                    record.active - 1
                ).coerceAtLeast(0)

                if (
                    record.status != "cancelled" &&
                    record.active == 0 &&
                    record.completed == record.targets.size
                ) {
                    record.status = "completed"
                } else if (
                    record.status == "pausing" &&
                    record.active == 0
                ) {
                    record.status = "paused"
                }

                record.updatedAt = System.currentTimeMillis()
                record.changed.signalAll()
            }
        }
    }

    private fun NativeProbeResult.toJsObject(): JSObject {
        return JSObject().apply {
            put("ip", ip)
            put("countryCode", countryCode ?: JSONObject.NULL)
            put("port", port)
            put("servername", servername)
            put("status", status)
            put("tcpMs", tcpMs ?: JSONObject.NULL)
            put("tlsMs", tlsMs ?: JSONObject.NULL)
            put("totalMs", totalMs)
            put("tlsVersion", tlsVersion ?: JSONObject.NULL)
            put("authorized", authorized ?: JSONObject.NULL)
            put("error", error ?: JSONObject.NULL)
        }
    }

    private fun snapshotLocked(
        record: ScanRecord
    ): JSObject {

        val total = record.targets.size

        return JSObject().apply {
            put("status", record.status)
            put("total", total)
            put("completed", record.completed)
            put("successful", record.successful)
            put("failed", record.failed)
            put("cancelled", record.cancelled)
            put(
                "pending",
                (total - record.completed - record.active)
                    .coerceAtLeast(0)
            )
            put("active", record.active)
        }
    }

    fun getScan(
        scanId: String,
        after: Int
    ): JSObject {

        require(after >= 0) {
            "Invalid results cursor"
        }

        val record = findScan(scanId)

        return record.lock.withLock {

            require(after <= record.results.size) {
                "Results cursor is out of range"
            }

            val end = minOf(
                after + PAGE_SIZE,
                record.results.size
            )

            val pageResults = record.results.subList(
                after,
                end
            )

            val nextCursor = end

            JSObject().apply {
                put("id", record.id)
                put("createdAt", record.createdAt)
                put("updatedAt", record.updatedAt)
                put("snapshot", snapshotLocked(record))
                put("plan", record.plan)
                put("results", JSArray(pageResults))
                put("nextCursor", nextCursor)
                put("hasMore", nextCursor < record.results.size)
                put("resultsCount", record.results.size)
            }
        }
    }

    fun performAction(
        scanId: String,
        action: String
    ): JSObject {

        val record = findScan(scanId)
        val socketsToClose = ArrayList<Socket>()

        val response = record.lock.withLock {

            when (action) {

                "pause" -> {
                    if (record.status == "running") {
                        record.status = if (record.active == 0) {
                            "paused"
                        } else {
                            "pausing"
                        }
                    }
                }

                "resume" -> {
                    if (
                        record.status == "paused" ||
                        record.status == "pausing"
                    ) {
                        record.status = "running"
                        record.changed.signalAll()
                    }
                }

                "cancel" -> {
                    if (
                        record.status != "completed" &&
                        record.status != "cancelled"
                    ) {
                        record.status = "cancelled"
                        socketsToClose.addAll(record.activeSockets)
                        record.changed.signalAll()
                    }
                }

                else -> throw IllegalArgumentException(
                    "Unknown scan action"
                )
            }

            record.updatedAt = System.currentTimeMillis()

            JSObject().apply {
                put("id", record.id)
                put("snapshot", snapshotLocked(record))
            }
        }

        socketsToClose.forEach { socket ->
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }

        return response
    }
}
