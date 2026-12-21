// swift-tools-version:5.9
// Credenza core for Swift (m0-bindings task 3.2): the UniFFI-generated module over
// Credenza.xcframework (built by scripts/build-xcframework: ios-arm64, ios-arm64-simulator,
// macos-arm64). No network API: communication between parties is TSP (adr:0020).
import PackageDescription

let package = Package(
    name: "Credenza",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "Credenza", targets: ["Credenza"])],
    targets: [
        .binaryTarget(name: "credenza_ffiFFI", path: "Credenza.xcframework"),
        .target(
            name: "Credenza",
            dependencies: ["credenza_ffiFFI"],
            path: "generated",
            exclude: ["credenza_ffiFFI.h", "credenza_ffiFFI.modulemap"],
            sources: ["credenza_ffi.swift"]
        ),
        .testTarget(name: "CredenzaTests", dependencies: ["Credenza"], path: "Tests/CredenzaTests"),
    ]
)
