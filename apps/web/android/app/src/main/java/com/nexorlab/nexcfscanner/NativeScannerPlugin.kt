package com.nexorlab.nexcfscanner

import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin

@CapacitorPlugin(name = "NativeScanner")
class NativeScannerPlugin : Plugin() {

    private val scanManager: NativeScanManager by lazy {
        NativeScanManager()
    }

    @PluginMethod
    fun getHealth(call: PluginCall) {
        val result = JSObject().apply {
            put("status", "ok")
            put("service", "NexCFScanner Android Engine")
            put("version", "0.2.0")
        }

        call.resolve(result)
    }

    @PluginMethod
    fun createScan(call: PluginCall) {
        try {
            val targetsArray = call.getArray("targets")
                ?: throw IllegalArgumentException("Scan targets are required")

            val plan = call.getObject("plan")
                ?: throw IllegalArgumentException("Scan plan is required")

            val concurrency = call.getInt("concurrency") ?: 20
            val timeoutMs = call.getInt("timeoutMs") ?: 7000

            val targets = ArrayList<NativeProbeTarget>(
                targetsArray.length()
            )

            for (index in 0 until targetsArray.length()) {
                val item = targetsArray.getJSONObject(index)

                val ip = item.getString("ip")
                    ?: throw IllegalArgumentException("Invalid target IP")

                val port = item.getInt("port")
                    ?: throw IllegalArgumentException("Invalid target port")

                val servername = item.getString("servername")
                    ?: throw IllegalArgumentException("Invalid target SNI")

                targets.add(
                    NativeProbeTarget(
                        ip = ip,
                        port = port,
                        servername = servername
                    )
                )
            }

            val response = scanManager.createScan(
                targets = targets,
                plan = plan,
                concurrency = concurrency,
                timeoutMs = timeoutMs
            )

            call.resolve(response)

        } catch (error: Exception) {
            call.reject(
                error.message ?: "Could not create scan",
                error
            )
        }
    }

    @PluginMethod
    fun getScan(call: PluginCall) {
        try {
            val scanId = call.getString("scanId")
                ?: throw IllegalArgumentException("Scan ID is required")

            val after = call.getInt("after") ?: 0

            val response = scanManager.getScan(
                scanId = scanId,
                after = after
            )

            call.resolve(response)

        } catch (error: Exception) {
            call.reject(
                error.message ?: "Could not retrieve scan",
                error
            )
        }
    }

    @PluginMethod
    fun performScanAction(call: PluginCall) {
        try {
            val scanId = call.getString("scanId")
                ?: throw IllegalArgumentException("Scan ID is required")

            val action = call.getString("action")
                ?: throw IllegalArgumentException("Scan action is required")

            val response = scanManager.performAction(
                scanId = scanId,
                action = action
            )

            call.resolve(response)

        } catch (error: Exception) {
            call.reject(
                error.message ?: "Scan action failed",
                error
            )
        }
    }
}
