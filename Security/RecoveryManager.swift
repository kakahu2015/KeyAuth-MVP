import Foundation
import CryptoKit
import Security
import CloudKit
@preconcurrency import LocalAuthentication

enum RecoveryError: LocalizedError {
    case invalidRecoveryKey
    case envelopeMissing
    case malformedEnvelope
    case recoveryKeyUnavailable
    case alreadyEnabled
    case rollbackDetected
    case epochOverflow

    var errorDescription: String? {
        switch self {
        case .invalidRecoveryKey:
            return String(localized: "Recovery key is invalid.")
        case .envelopeMissing:
            return String(localized: "There is no recovery data in iCloud.")
        case .malformedEnvelope:
            return String(localized: "The recovery data is invalid or corrupted.")
        case .recoveryKeyUnavailable:
            return String(localized: "The device recovery key is unavailable.")
        case .alreadyEnabled:
            return String(
                localized: "iCloud recovery is already enabled. A new recovery key cannot be generated."
            )
        case .rollbackDetected:
            return String(localized: "Recovery data rollback detected.")
        case .epochOverflow:
            return String(localized: "The recovery data version limit was reached.")
        }
    }
}

struct RecoveryKeyringSnapshot: Sendable {
    let epoch: UInt64
    let currentVersion: Int
    let keyData: [Int: Data]
    let encryptedBlob: Data
}

struct RecoverySetupResult: Sendable {
    let code: String
    let key: SymmetricKey
}

actor RecoveryManager {
    static let shared = RecoveryManager()

    private static let aad = Data(
        "KeyAuth/RecoveryEnvelope/v1".utf8
    )

    func enableRecovery(
        keys: [Int: SymmetricKey],
        currentVersion: Int
    ) async throws -> RecoverySetupResult {
        // Reuse a key saved by an interrupted setup; never publish an
        // envelope before its key is durable on this device.
        let existingKey = try await KeychainManager.shared.readRecoveryKey(context: LAContext())
        if existingKey == nil, try await cloudRecoveryExists() {
            throw RecoveryError.alreadyEnabled
        }
        let rawRecoveryKey: Data
        if let existingKey {
            rawRecoveryKey = Self.data(from: existingKey)
        } else {
            rawRecoveryKey = try random32()
            try await KeychainManager.shared.storeRecoveryKey(rawRecoveryKey)
        }
        let recoveryKey = SymmetricKey(data: rawRecoveryKey)

        try await updateEnvelope(
            recoveryKey: recoveryKey,
            keys: keys,
            currentVersion: currentVersion
        )

        return RecoverySetupResult(
            code: Self.encodeRecoveryKey(rawRecoveryKey),
            key: recoveryKey
        )
    }

    func updateEnvelope(
        recoveryKey: SymmetricKey,
        keys: [Int: SymmetricKey],
        currentVersion: Int
    ) async throws {
        guard keys[currentVersion] != nil,
              !keys.isEmpty
        else {
            throw RecoveryError.malformedEnvelope
        }

        let hasAcceptedEnvelope = try await KeychainManager.shared
            .hasAcceptedRecoveryEpoch()
        let previousEpoch: UInt64
        let expectedEncryptedBlob: Data?
        do {
            let snapshot = try await fetchKeyring(
                recoveryKey: recoveryKey
            )
            guard currentVersion >= snapshot.currentVersion,
                  snapshot.keyData.allSatisfy({ version, data in
                      guard let proposed = keys[version] else {
                          return currentVersion == snapshot.currentVersion && version < currentVersion
                      }
                      return Self.data(from: proposed) == data
                  }) else {
                throw CloudKitManagerError.recoveryEnvelopeChanged
            }
            previousEpoch = snapshot.epoch
            expectedEncryptedBlob = snapshot.encryptedBlob
        } catch RecoveryError.envelopeMissing {
            guard !hasAcceptedEnvelope else {
                throw RecoveryError.rollbackDetected
            }
            previousEpoch = 0
            expectedEncryptedBlob = nil
        }

        let (epoch, overflow) = previousEpoch.addingReportingOverflow(1)
        guard !overflow else {
            throw RecoveryError.epochOverflow
        }

        let bundle = RecoveryKeyBundle(
            epoch: epoch,
            currentVersion: currentVersion,
            keys: keys
                .sorted { $0.key < $1.key }
                .map {
                    RecoveryMasterKey(
                        version: $0.key,
                        keyData: Self.data(from: $0.value)
                    )
                }
        )

        let plaintext = try JSONEncoder().encode(bundle)
        let sealed = try AES.GCM.seal(
            plaintext,
            using: recoveryKey,
            authenticating: Self.aad
        )

        guard let combined = sealed.combined else {
            throw RecoveryError.malformedEnvelope
        }

        let envelope = RecoveryEnvelope(
            encryptedBlob: combined,
            formatVersion: RecoveryEnvelope.currentVersion,
            updatedAt: .now
        )

        try Task.checkCancellation()
        try await CloudKitManager.shared.saveRecoveryEnvelope(
            envelope,
            expectedEncryptedBlob: expectedEncryptedBlob
        )
        try await KeychainManager.shared.recordAcceptedRecoveryEpoch(epoch)
    }

    func fetchKeyring(
        recoveryKey: SymmetricKey
    ) async throws -> RecoveryKeyringSnapshot {
        guard let envelope = try await CloudKitManager.shared
            .fetchRecoveryEnvelope()
        else {
            throw RecoveryError.envelopeMissing
        }

        guard envelope.formatVersion == RecoveryEnvelope.currentVersion else {
            throw RecoveryError.malformedEnvelope
        }

        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.SealedBox(combined: envelope.encryptedBlob)
        } catch {
            throw RecoveryError.malformedEnvelope
        }

        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(
                box,
                using: recoveryKey,
                authenticating: Self.aad
            )
        } catch {
            throw RecoveryError.invalidRecoveryKey
        }

        let bundle: RecoveryKeyBundle
        do {
            bundle = try JSONDecoder().decode(
                RecoveryKeyBundle.self,
                from: plaintext
            )
        } catch {
            throw RecoveryError.malformedEnvelope
        }

        let highestAcceptedEpoch = try await KeychainManager.shared
            .highestAcceptedRecoveryEpoch()
        guard bundle.epoch >= highestAcceptedEpoch else {
            throw RecoveryError.rollbackDetected
        }

        guard bundle.currentVersion > 0,
              !bundle.keys.isEmpty
        else {
            throw RecoveryError.malformedEnvelope
        }

        var result: [Int: Data] = [:]

        for item in bundle.keys {
            guard item.version > 0,
                  item.keyData.count == 32,
                  result[item.version] == nil
            else {
                throw RecoveryError.malformedEnvelope
            }

            result[item.version] = item.keyData
        }

        guard result[bundle.currentVersion] != nil else {
            throw RecoveryError.malformedEnvelope
        }

        try await KeychainManager.shared.recordAcceptedRecoveryEpoch(
            bundle.epoch
        )

        return RecoveryKeyringSnapshot(
            epoch: bundle.epoch,
            currentVersion: bundle.currentVersion,
            keyData: result,
            encryptedBlob: envelope.encryptedBlob
        )
    }

    func restore(recoveryCode: String) async throws {
        let rawRecoveryKey = try Self.decodeRecoveryKey(recoveryCode)
        let recoveryKey = SymmetricKey(data: rawRecoveryKey)
        let snapshot = try await fetchKeyring(recoveryKey: recoveryKey)

        try await KeychainManager.shared.installRecoveredKeyring(
            snapshot.keyData,
            currentVersion: snapshot.currentVersion
        )

        try await KeychainManager.shared.storeRecoveryKey(rawRecoveryKey)
    }

    func cloudRecoveryExists() async throws -> Bool {
        guard await CloudKitManager.shared.isConfigured else {
            return false
        }

        let status = try await CloudKitManager.shared.accountStatus()
        guard status == .available else {
            return false
        }

        return try await CloudKitManager.shared.fetchRecoveryEnvelope() != nil
    }

    private func random32() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(
            kSecRandomDefault,
            bytes.count,
            &bytes
        )

        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }

        return Data(bytes)
    }

    private static func data(from key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    private static func encodeRecoveryKey(_ data: Data) -> String {
        let value = data
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        return "KA1-\(value)"
    }

    private static func decodeRecoveryKey(_ code: String) throws -> Data {
        var value = code.trimmingCharacters(in: .whitespacesAndNewlines)

        guard value.hasPrefix("KA1-") else {
            throw RecoveryError.invalidRecoveryKey
        }

        value.removeFirst(4)
        value = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        while value.count % 4 != 0 {
            value += "="
        }

        guard let data = Data(base64Encoded: value),
              data.count == 32
        else {
            throw RecoveryError.invalidRecoveryKey
        }

        return data
    }
}
