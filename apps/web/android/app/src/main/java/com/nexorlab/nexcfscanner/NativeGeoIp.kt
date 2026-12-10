package com.nexorlab.nexcfscanner

import android.content.Context
import android.util.Log
import com.maxmind.db.Reader
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

internal object NativeGeoIp {

    private const val TAG = "NexCFScanner-GeoIP"
    private const val REFRESH_INTERVAL_MS = 24L * 60 * 60 * 1000
    private const val CHECKSUM_TIMEOUT_MS = 15_000
    private const val DATABASE_TIMEOUT_MS = 45_000
    private const val MAX_DATABASE_BYTES = 64L * 1024 * 1024

    private data class DatabaseSpec(
        val family: String,
        val fileName: String,
        val url: String
    )

    private val databases = listOf(
        DatabaseSpec(
            family = "ipv4",
            fileName = "server-country-ipv4.mmdb",
            url = "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.mmdb"
        ),
        DatabaseSpec(
            family = "ipv6",
            fileName = "server-country-ipv6.mmdb",
            url = "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv6.mmdb"
        )
    )

    private val readers = ConcurrentHashMap<String, Reader>()

    private val readerLocks = mapOf(
        "ipv4" to ReentrantReadWriteLock(),
        "ipv6" to ReentrantReadWriteLock()
    )

    private val refreshInProgress =
        ConcurrentHashMap.newKeySet<String>()

    private val downloadExecutor =
        Executors.newFixedThreadPool(2) { runnable ->
            Thread(runnable, "NexCFScanner-GeoIP").apply {
                isDaemon = true
            }
        }

    private val refreshScheduler =
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "NexCFScanner-GeoIP-Scheduler").apply {
                isDaemon = true
            }
        }

    @Volatile
    private var databaseDirectory: File? = null

    @Volatile
    private var initialized = false

    fun initialize(context: Context) {
        if (initialized) return

        synchronized(this) {
            if (initialized) return

            val directory = File(
                context.applicationContext.filesDir,
                "geoip"
            )

            if (!directory.exists() && !directory.mkdirs()) {
                Log.w(TAG, "Could not create GeoIP directory.")
                initialized = true
                return
            }

            databaseDirectory = directory

            for (spec in databases) {
                val databaseFile = File(directory, spec.fileName)

                recoverDatabaseFile(databaseFile)

                if (databaseFile.isFile && databaseFile.length() > 0) {
                    try {
                        readers[spec.family] = Reader(databaseFile)
                        Log.i(TAG, "Loaded local ${spec.family} database.")
                    } catch (error: Exception) {
                        Log.w(TAG, "Could not load ${spec.family} database.", error)
                    }
                }

                val lastChecked = readLastCheckTime(spec)
                val refreshDue =
                    !readers.containsKey(spec.family) ||
                    lastChecked == null ||
                    System.currentTimeMillis() - lastChecked >= REFRESH_INTERVAL_MS

                if (refreshDue) {
                    scheduleRefresh(spec)
                }
            }

            initialized = true

            refreshScheduler.scheduleAtFixedRate(
                {
                    databases.forEach { spec ->
                        scheduleRefresh(spec)
                    }
                },
                REFRESH_INTERVAL_MS,
                REFRESH_INTERVAL_MS,
                TimeUnit.MILLISECONDS
            )
        }
    }

    fun lookupCountryCode(ip: String): String? {
        val parsed = parseNumericAddress(ip) ?: return null
        val family = parsed.first
        val address = parsed.second

        val lock = readerLocks[family] ?: return null

        return lock.read {
            val activeReader = readers[family] ?: return@read null

            try {
                val record = activeReader.get(
                    address,
                    Map::class.java
                ) as? Map<*, *> ?: return@read null

                val country = record["country"] as? Map<*, *>
                    ?: return@read null

                val countryCode = country["iso_code"] as? String
                    ?: return@read null

                if (!countryCode.matches(Regex("^[a-zA-Z]{2}$"))) {
                    return@read null
                }

                countryCode.uppercase(Locale.ROOT)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun parseNumericAddress(
        ip: String
    ): Pair<String, InetAddress>? {

        val value = ip.trim()

        if (value.isEmpty() || value.contains('%')) {
            return null
        }

        if (value.contains(':')) {
            if (!value.matches(Regex("^[0-9a-fA-F:.]+$"))) {
                return null
            }

            return try {
                val address = InetAddress.getByName(value)

                if (address !is Inet6Address) {
                    null
                } else {
                    "ipv6" to address
                }
            } catch (_: Exception) {
                null
            }
        }

        val parts = value.split(".")

        if (parts.size != 4) return null

        val bytes = ByteArray(4)

        for (index in parts.indices) {
            val part = parts[index]

            if (part.isEmpty() || part.length > 3) {
                return null
            }

            val number = part.toIntOrNull()
                ?: return null

            if (number !in 0..255) {
                return null
            }

            bytes[index] = number.toByte()
        }

        return try {
            "ipv4" to InetAddress.getByAddress(bytes)
        } catch (_: Exception) {
            null
        }
    }

    private fun scheduleRefresh(spec: DatabaseSpec) {
        if (refreshInProgress.contains(spec.family)) return

        downloadExecutor.execute {
            refreshDatabaseSafely(spec)
        }
    }

    private fun refreshDatabaseSafely(spec: DatabaseSpec) {
        if (!refreshInProgress.add(spec.family)) return

        try {
            refreshDatabase(spec)
        } catch (error: Exception) {
            Log.w(TAG, "Could not refresh ${spec.family} database.", error)
        } finally {
            refreshInProgress.remove(spec.family)
        }
    }

    private fun refreshDatabase(spec: DatabaseSpec) {
        val directory = databaseDirectory ?: return

        val checksumUrl = spec.url.replace(
            "/download/latest/",
            "/download/checksum/"
        ) + ".sha256"

        val checksumContent = fetchText(
            checksumUrl,
            CHECKSUM_TIMEOUT_MS
        )

        val expectedChecksum = Regex(
            "\\b[a-fA-F0-9]{64}\\b"
        ).find(checksumContent)?.value?.lowercase(Locale.ROOT)
            ?: throw IOException("Invalid SHA-256 checksum for ${spec.family}")

        val databaseFile = File(directory, spec.fileName)

        if (databaseFile.isFile) {
            if (sha256(databaseFile) == expectedChecksum) {
                val lock = readerLocks.getValue(spec.family)

                lock.write {
                    if (!readers.containsKey(spec.family)) {
                        readers[spec.family] = Reader(databaseFile)
                    }
                }

                markChecked(spec)
                Log.i(TAG, "${spec.family} database is up to date.")
                return
            }
        }

        Log.i(TAG, "Downloading ${spec.family} database...")

        val temporaryFile = File(
            directory,
            "${spec.fileName}.${System.nanoTime()}.tmp"
        )

        try {
            downloadToFile(spec.url, temporaryFile)

            if (sha256(temporaryFile) != expectedChecksum) {
                throw IOException(
                    "${spec.family} database SHA-256 verification failed."
                )
            }

            // Opening the downloaded file validates its MMDB structure.
            val candidateReader = Reader(temporaryFile)
            var installed = false

            try {
                val lock = readerLocks.getValue(spec.family)

                lock.write {
                    val backupFile = File(
                        directory,
                        "${spec.fileName}.bak"
                    )

                    if (backupFile.exists() && !backupFile.delete()) {
                        throw IOException("Could not remove old database backup.")
                    }

                    val hadPreviousDatabase = databaseFile.exists()

                    if (
                        hadPreviousDatabase &&
                        !databaseFile.renameTo(backupFile)
                    ) {
                        throw IOException("Could not back up the existing database.")
                    }

                    if (!temporaryFile.renameTo(databaseFile)) {
                        if (
                            hadPreviousDatabase &&
                            !backupFile.renameTo(databaseFile)
                        ) {
                            throw IOException(
                                "Database replacement failed and backup restoration failed."
                            )
                        }

                        throw IOException("Could not install the new database.")
                    }

                    val previousReader = readers.put(
                        spec.family,
                        candidateReader
                    )

                    installed = true

                    try {
                        previousReader?.close()
                    } catch (error: Exception) {
                        Log.w(TAG, "Could not close previous reader.", error)
                    }

                    if (backupFile.exists() && !backupFile.delete()) {
                        Log.w(TAG, "Could not remove old database backup.")
                    }
                }
            } finally {
                if (!installed) {
                    candidateReader.close()
                }
            }

            markChecked(spec)
            Log.i(TAG, "${spec.family} database downloaded and verified.")

        } finally {
            if (temporaryFile.exists()) {
                temporaryFile.delete()
            }
        }
    }

    private fun recoverDatabaseFile(databaseFile: File) {
        val backupFile = File(
            databaseFile.parentFile,
            "${databaseFile.name}.bak"
        )

        if (!databaseFile.exists() && backupFile.exists()) {
            if (!backupFile.renameTo(databaseFile)) {
                Log.w(TAG, "Could not restore database backup.")
            } else {
                Log.i(TAG, "Restored database from backup.")
            }
        } else if (databaseFile.exists() && backupFile.exists()) {
            if (!backupFile.delete()) {
                Log.w(TAG, "Could not remove stale database backup.")
            }
        }
    }

    private fun readLastCheckTime(spec: DatabaseSpec): Long? {
        val directory = databaseDirectory ?: return null
        val file = File(directory, "${spec.fileName}.last-checked")

        return try {
            file.readText().trim().toLongOrNull()
                ?.takeIf { it > 0 }
        } catch (_: Exception) {
            null
        }
    }

    private fun markChecked(spec: DatabaseSpec) {
        val directory = databaseDirectory ?: return

        File(
            directory,
            "${spec.fileName}.last-checked"
        ).writeText(System.currentTimeMillis().toString())
    }

    private fun fetchText(
        url: String,
        timeoutMs: Int
    ): String {
        val connection = openConnection(url, timeoutMs)

        try {
            val status = connection.responseCode

            if (status !in 200..299) {
                throw IOException("HTTP $status while requesting checksum.")
            }

            return connection.inputStream
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }

    private fun downloadToFile(
        url: String,
        destination: File
    ) {
        val connection = openConnection(
            url,
            DATABASE_TIMEOUT_MS
        )

        try {
            val status = connection.responseCode

            if (status !in 200..299) {
                throw IOException("Database download failed: HTTP $status")
            }

            val contentLength = connection.contentLengthLong

            if (contentLength > MAX_DATABASE_BYTES) {
                throw IOException("GeoIP database exceeds the size limit.")
            }

            var totalBytes = 0L

            FileOutputStream(destination).use { output ->
                connection.inputStream.use { input ->
                    val buffer = ByteArray(64 * 1024)

                    while (true) {
                        val count = input.read(buffer)

                        if (count < 0) break

                        totalBytes += count

                        if (totalBytes > MAX_DATABASE_BYTES) {
                            throw IOException("GeoIP database exceeds the size limit.")
                        }

                        output.write(buffer, 0, count)
                    }
                }

                output.flush()
                output.fd.sync()
            }

            if (totalBytes == 0L) {
                throw IOException("Downloaded GeoIP database is empty.")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun openConnection(
        url: String,
        timeoutMs: Int
    ): HttpURLConnection {
        return (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "NexCFScanner/0.2.0")
        }
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")

        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)

            while (true) {
                val count = input.read(buffer)

                if (count < 0) break

                digest.update(buffer, 0, count)
            }
        }

        return BigInteger(1, digest.digest())
            .toString(16)
            .padStart(64, '0')
    }
}