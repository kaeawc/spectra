// The full core's Swift bindings end to end on the macOS host (scripts/mobile-bindings.sh):
// compiled with SpectraMobileCore.swift against a host build of the static library, so every
// call crosses the real FFI. Exits non-zero on the first wrong answer.
import Foundation

func check(_ ok: Bool, _ what: String) {
    if !ok {
        FileHandle.standardError.write("smoke: \(what)\n".data(using: .utf8)!)
        exit(1)
    }
}

let engine = try Engine(config: EngineConfig())
let caps = engine.capabilities()
check(caps.tier == .store && caps.trackers && caps.persistence && !caps.packetCapture, "capabilities \(caps)")

check(!engine.ingestPacket(packet: Data([0xff, 0xff]), timestampMicros: 1, appUid: nil), "a junk packet decoded")
check(engine.report(nowMicros: 2).stats.decodeErrors == 1, "decode error not counted")

engine.setAppMetadata(meta: AppMetadata(
    uid: 10123, appId: "com.example.app", label: "Example",
    declaredPermissions: ["b", "a", "a"], declaredHosts: []))
check(engine.report(nowMicros: 3).apps.isEmpty, "an app without traffic was reported")

do {
    _ = try engine.attributeFlow(
        key: FlowKeyRecord(protocol: 6, localAddr: "not-an-address", localPort: 1, remoteAddr: "192.0.2.1", remotePort: 2),
        appUid: 10123)
    check(false, "attributeFlow accepted a bad address")
} catch MobileError.InvalidAddress {
}

do {
    _ = try Engine(config: EngineConfig(maxFlows: 0))
    check(false, "maxFlows 0 accepted")
} catch MobileError.InvalidConfig {
}

let json = try engine.reportJson(nowMicros: 4)
check(json.hasPrefix("{\"generated_at_micros\":4,"), "report JSON \(json.prefix(60))")
print("smoke: ok")
