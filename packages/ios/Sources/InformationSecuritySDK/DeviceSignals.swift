import Foundation
#if canImport(Darwin)
import Darwin
import MachO
#endif

/// Local hints only. A compromised client can suppress or forge every field.
public struct DeviceSignals: Codable {
    public let platform: String
    public let rootJailbreakHint: Bool
    public let debuggerAttached: Bool?
    public let debuggable: Bool?
    public let instrumentationHint: Bool?
}

public enum DeviceSignalCollector {
    // Query only this process. A failed query remains unknown.
    private static func debuggerHint() -> Bool? {
        #if canImport(Darwin)
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let result = mib.withUnsafeMutableBufferPointer { ptr in
            sysctl(ptr.baseAddress, 4, &info, &size, nil, 0)
        }
        guard result == 0, size > 0 else { return nil }
        return (info.kp_proc.p_flag & P_TRACED) != 0
        #else
        return nil
        #endif
    }

    private static func instrumentationHint() -> Bool? {
        #if canImport(Darwin)
        let count = _dyld_image_count()
        for index in 0..<count {
            guard let name = _dyld_get_image_name(index) else { continue }
            let image = String(cString: name).lowercased()
            if ["fridagadget", "frida-agent", "substrate", "libhooker"].contains(where: { image.contains($0) }) {
                return true
            }
        }
        return false
        #else
        return nil
        #endif
    }

    public static func collect() -> DeviceSignals {
        let paths = ["/Applications/Cydia.app", "/private/var/lib/apt", "/bin/bash"]
        let hint = paths.contains { FileManager.default.fileExists(atPath: $0) }
        return DeviceSignals(platform: "ios", rootJailbreakHint: hint,
                             debuggerAttached: debuggerHint(), debuggable: nil,
                             instrumentationHint: instrumentationHint())
    }
}
