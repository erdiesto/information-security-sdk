import Foundation

/// Local hints only. A compromised client can suppress or forge every field.
public struct DeviceSignals: Codable {
    public let platform: String
    public let rootJailbreakHint: Bool
    public let debuggerAttached: Bool?
    public let debuggable: Bool?
}

public enum DeviceSignalCollector {
    public static func collect() -> DeviceSignals {
        let paths = ["/Applications/Cydia.app", "/private/var/lib/apt", "/bin/bash"]
        let hint = paths.contains { FileManager.default.fileExists(atPath: $0) }
        return DeviceSignals(platform: "ios", rootJailbreakHint: hint,
                             debuggerAttached: nil, debuggable: nil)
    }
}
