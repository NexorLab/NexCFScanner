package com.nexorlab.nexcfscanner

import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal data class NativeProbeTarget(
    val ip: String,
    val port: Int,
    val servername: String
)

internal data class NativeProbeResult(
    val ip: String,
    val countryCode: String? = null,
    val port: Int,
    val servername: String,
    val status: String,
    val tcpMs: Double?,
    val tlsMs: Double?,
    val totalMs: Double,
    val tlsVersion: String?,
    val authorized: Boolean?,
    val error: String?
)

internal object NativeProbe {

    private val timeoutScheduler =
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "NexCFScanner-ProbeTimeout").apply {
                isDaemon = true
            }
        }

    private fun elapsedMs(start: Long, end: Long): Double {
        return (end - start) / 1_000_000.0
    }

    private fun parseNumericAddress(ip: String): InetAddress {
        require(ip.isNotBlank()) { "Invalid IP address" }
        require(!ip.contains('%')) { "Invalid IP address" }

        if (ip.contains(':')) {
            require(ip.matches(Regex("^[0-9a-fA-F:.]+$"))) {
                "Invalid IP address"
            }

            val address = InetAddress.getByName(ip)

            require(address is Inet6Address) {
                "Invalid IP address"
            }

            return address
        }

        val parts = ip.split(".")

        require(parts.size == 4) { "Invalid IP address" }

        val bytes = parts.map { part ->
            require(part.isNotEmpty() && part.length <= 3) {
                "Invalid IP address"
            }

            val value = part.toIntOrNull()

            require(value != null && value in 0..255) {
                "Invalid IP address"
            }

            value.toByte()
        }.toByteArray()

        return InetAddress.getByAddress(bytes)
    }

    private fun isIpLiteral(value: String): Boolean {
        if (value.contains(':')) return true

        return value.matches(
            Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        )
    }

    fun execute(
        target: NativeProbeTarget,
        timeoutMs: Int,
        isCancelled: () -> Boolean,
        onSocketOpened: (Socket) -> Unit
    ): NativeProbeResult {

        require(timeoutMs in 1_000..30_000) {
            "Invalid timeout"
        }

        require(target.port in 1..65_535) {
            "Invalid port"
        }

        val servername = target.servername.trim()

        require(servername.isNotEmpty() && servername.length <= 253) {
            "SNI servername is required"
        }

        val address = parseNumericAddress(target.ip)
        val started = System.nanoTime()

        var tcpConnectedAt: Long? = null
        var rawSocket: Socket? = null
        var tlsSocket: SSLSocket? = null
        var timeoutTask: ScheduledFuture<*>? = null

        val timeoutTriggered = AtomicBoolean(false)

        try {
            if (isCancelled()) {
                throw InterruptedException("Probe cancelled")
            }

            val socket = Socket()
            rawSocket = socket
            socket.tcpNoDelay = true

            onSocketOpened(socket)

            if (isCancelled()) {
                throw InterruptedException("Probe cancelled")
            }

            timeoutTask = timeoutScheduler.schedule({
                timeoutTriggered.set(true)

                try {
                    socket.close()
                } catch (_: Exception) {
                }
            }, timeoutMs.toLong(), TimeUnit.MILLISECONDS)

            socket.connect(
                InetSocketAddress(address, target.port),
                timeoutMs
            )

            tcpConnectedAt = System.nanoTime()

            if (isCancelled()) {
                throw InterruptedException("Probe cancelled")
            }

            val remainingMs = (
                timeoutMs - elapsedMs(started, tcpConnectedAt).toLong()
            ).coerceAtLeast(1L).toInt()

            val factory =
                SSLSocketFactory.getDefault() as SSLSocketFactory

            val secureSocket = factory.createSocket(
                socket,
                servername,
                target.port,
                true
            ) as SSLSocket

            tlsSocket = secureSocket
            secureSocket.soTimeout = remainingMs

            val parameters: SSLParameters = secureSocket.sslParameters
            parameters.endpointIdentificationAlgorithm = "HTTPS"

            if (!isIpLiteral(servername)) {
                parameters.serverNames = listOf(SNIHostName(servername))
            }

            secureSocket.sslParameters = parameters
            secureSocket.startHandshake()

            if (isCancelled()) {
                throw InterruptedException("Probe cancelled")
            }

            val completedAt = System.nanoTime()
            val elapsedNanos = completedAt - started
            val timeoutNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())

            if (timeoutTriggered.get() || elapsedNanos >= timeoutNanos) {
                throw SocketTimeoutException("Connection timed out")
            }

            val totalMs = elapsedMs(started, completedAt)
            val tcpMs = elapsedMs(started, tcpConnectedAt)

            return NativeProbeResult(
                ip = target.ip,
                port = target.port,
                servername = servername,
                status = "success",
                tcpMs = tcpMs,
                tlsMs = (totalMs - tcpMs).coerceAtLeast(0.0),
                totalMs = totalMs,
                tlsVersion = secureSocket.session.protocol,
                authorized = true,
                error = null
            )

        } catch (error: Exception) {
            val completedAt = System.nanoTime()
            val totalMs = elapsedMs(started, completedAt)

            val cancelled =
                isCancelled() || error is InterruptedException

            val timedOut =
                timeoutTriggered.get() ||
                error is SocketTimeoutException ||
                totalMs >= timeoutMs

            val status = when {
                cancelled -> "cancelled"
                timedOut -> "timeout"
                tcpConnectedAt == null -> "tcp_failed"
                else -> "tls_failed"
            }

            return NativeProbeResult(
                ip = target.ip,
                port = target.port,
                servername = servername,
                status = status,
                tcpMs = tcpConnectedAt?.let {
                    elapsedMs(started, it)
                },
                tlsMs = null,
                totalMs = totalMs,
                tlsVersion = null,
                authorized = null,
                error = when (status) {
                    "cancelled" -> "Probe cancelled"
                    "timeout" -> "Connection timed out"
                    else -> error.message ?: error.javaClass.simpleName
                }
            )

        } finally {
            timeoutTask?.cancel(false)

            try {
                tlsSocket?.close()
            } catch (_: Exception) {
            }

            try {
                rawSocket?.close()
            } catch (_: Exception) {
            }
        }
    }
}
