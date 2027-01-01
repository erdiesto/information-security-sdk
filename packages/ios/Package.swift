// swift-tools-version: 5.7
import PackageDescription

let package = Package(
    name: "InformationSecuritySDK",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "InformationSecuritySDK", targets: ["InformationSecuritySDK"])],
    targets: [.target(name: "InformationSecuritySDK")]
)
