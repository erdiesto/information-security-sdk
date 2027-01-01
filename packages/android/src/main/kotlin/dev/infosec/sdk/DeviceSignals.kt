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
    val debuggable: Boolean
)

object DeviceSignalCollector {
    fun collect(context: Context): DeviceSignals {
        val paths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su")
        val rootHint = paths.any { path ->
            try { File(path).exists() } catch (_: SecurityException) { false }
        }
        return DeviceSignals(
            rootJailbreakHint = rootHint,
            debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger(),
            debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        )
    }
}
