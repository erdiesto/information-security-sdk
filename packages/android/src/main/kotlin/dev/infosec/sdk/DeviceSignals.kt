package dev.infosec.sdk

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import java.io.File

/** Local hints only. A compromised client can suppress or forge every field. */
data class DeviceSignals(
    val platform: String = "android",
    val rootJailbreakHint: Boolean,
    val debuggerAttached: Boolean,
    val debuggable: Boolean,
    val tracedProcessHint: Boolean? = null,
    val instrumentationHint: Boolean? = null
)

object DeviceSignalCollector {
    // Read only this process's status. Unknown is distinct from no trace.
    private fun tracedProcessHint(): Boolean? = try {
        File("/proc/self/status").bufferedReader().useLines { lines ->
            lines.take(100).firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')?.trim()?.toIntOrNull()?.let { it != 0 }
        }
    } catch (_: Exception) { null }

    // Inspect only names mapped into this process. Do not return paths.
    private fun instrumentationHint(): Boolean? = try {
        File("/proc/self/maps").bufferedReader().useLines { lines ->
            val iterator = lines.iterator()
            var count = 0
            while (iterator.hasNext() && count < 4096) {
                val line = iterator.next().lowercase()
                count++
                if (listOf("frida", "libxposed", "libsubstrate").any { it in line })
                    return@useLines true
            }
            if (iterator.hasNext()) null else false
        }
    } catch (_: Exception) { null }

    fun collect(context: Context): DeviceSignals {
        val paths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su")
        val rootHint = paths.any { path ->
            try { File(path).exists() } catch (_: SecurityException) { false }
        }
        return DeviceSignals(
            rootJailbreakHint = rootHint,
            debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger(),
            debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            tracedProcessHint = tracedProcessHint(),
            instrumentationHint = instrumentationHint()
        )
    }
}
