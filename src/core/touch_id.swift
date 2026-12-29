// The Secure Enclave key is device-bound and invalidated when fingerprints change.
// Only the encrypted key representation, a public point and ciphertext go to disk.
import AppKit
import CryptoKit
import Foundation
import LocalAuthentication

private struct Envelope: Codable {
    let enclave: Data
    let peer: Data
    let sealed: Data
}

@_cdecl("wispkey_touch_id_available")
public func available() -> Bool {
    let context = LAContext()
    defer { context.invalidate() }
    return SecureEnclave.isAvailable &&
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) &&
        context.biometryType == .touchID
}

private final class Approval: @unchecked Sendable {
    let done = DispatchSemaphore(value: 0)
    var approved = false

    func waitForScan() -> Bool {
        let deadline = DispatchTime.now() + 20
        if Thread.isMainThread && NSApp != nil {
            // A second scan must not extend the previous copy's lifetime.
            // Service the tray's modal timers without dispatching webview input.
            while DispatchTime.now() < deadline {
                if done.wait(timeout: .now()) == .success { return approved }
                if !RunLoop.current.run(mode: .modalPanel, before: Date(timeIntervalSinceNow: 0.05)) {
                    break
                }
            }
        }
        return done.wait(timeout: deadline) == .success && DispatchTime.now() < deadline && approved
    }
}

private func authenticate(_ context: LAContext, reason: String) -> Bool {
    context.localizedFallbackTitle = ""
    context.touchIDAuthenticationAllowableReuseDuration = 0
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
          context.biometryType == .touchID else { return false }
    let result = Approval()
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
        success, error in
        result.approved = success && error == nil
        result.done.signal()
    }
    // Stay inside the desktop request deadline. No second prompt or password fallback.
    guard result.waitForScan() else { return false }
    context.interactionNotAllowed = true
    return true
}

private typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey

private func wrappingKey(_ key: EnclaveKey, _ peer: P256.KeyAgreement.PublicKey,
                         _ binding: UnsafePointer<UInt8>) throws -> SymmetricKey {
    let secret = try key.sharedSecretFromKeyAgreement(with: peer)
    return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(bytes: binding, count: 32),
        sharedInfo: Data("wispkey-touch-id-v1".utf8), outputByteCount: 32)
}

@_cdecl("wispkey_touch_id_seal")
public func seal(_ input: UnsafePointer<UInt8>, _ binding: UnsafePointer<UInt8>,
          _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int {
    let context = LAContext()
    defer { context.invalidate() }
    do {
        guard let policy = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    [.privateKeyUsage, .biometryCurrentSet], nil),
              authenticate(context, reason: "Enable Touch ID for your WispKey vault") else { return 0 }
        let key = try EnclaveKey(accessControl: policy, authenticationContext: context)
        let peer = P256.KeyAgreement.PrivateKey().publicKey
        let wrapping = try wrappingKey(key, peer, binding)
        let bytes = UnsafeRawBufferPointer(start: input, count: 32)
        guard let sealed = try AES.GCM.seal(bytes, using: wrapping).combined else { return 0 }
        let encoded = try JSONEncoder().encode(Envelope(enclave: key.dataRepresentation,
                                                        peer: peer.x963Representation, sealed: sealed))
        guard encoded.count <= capacity else { return 0 }
        encoded.copyBytes(to: output, count: encoded.count)
        return encoded.count
    } catch { return 0 }
}

// Only an unconfirmed scan may offer another method. An invalid envelope
// or a key failure must terminate the original action.
@_cdecl("wispkey_touch_id_open")
public func openVault(_ input: UnsafePointer<UInt8>, _ length: Int, _ binding: UnsafePointer<UInt8>,
               _ reason: UnsafePointer<CChar>, _ output: UnsafeMutablePointer<UInt8>) -> Int32 {
    let context = LAContext()
    defer { context.invalidate() }
    do {
        let envelope = try JSONDecoder().decode(Envelope.self, from: Data(bytes: input, count: length))
        let box = try AES.GCM.SealedBox(combined: envelope.sealed)
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: envelope.peer)
        let key = try EnclaveKey(dataRepresentation: envelope.enclave, authenticationContext: context)
        guard authenticate(context, reason: String(cString: reason)) else { return 0 }
        var plaintext = try AES.GCM.open(box, using: wrappingKey(key, peer, binding))
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        guard plaintext.count == 32 else { return -1 }
        plaintext.copyBytes(to: output, count: 32)
        return 1
    } catch { return -1 }
}
