import Foundation
import LocalAuthentication
import Security

/// Design/code for storing the broker-derived Enpass database key in the
/// Keychain with user-presence/biometry protection.
///
/// Phase-2 status: compiled and access-control creation is self-tested only.
/// No real or dummy Keychain item is created, read, or deleted by this phase.
/// A later slice should create a disposable dummy item, verify it with Touch
/// ID, and clean it up before wiring the real derived key.
enum KeychainDesign {
    static let service = "com.rochak.enpass-agent-vault.broker"
    static let account = "derived-db-key"

    /// Short in-memory reuse window; never persist this window in the keychain.
    static let maxReuseWindowSeconds: TimeInterval = 60

    enum AccessPolicy {
        case biometryCurrentSet
        case userPresence
    }

    enum KeychainDesignError: Error, CustomStringConvertible {
        case accessControlCreationFailed(String)
        case unexpectedStatus(OSStatus)

        var description: String {
            switch self {
            case .accessControlCreationFailed(let message):
                return "SecAccessControlCreateWithFlags failed: \(message)"
            case .unexpectedStatus(let status):
                return "Keychain operation failed with status \(status)"
            }
        }
    }

    /// This-device-only, user-presence protected access control flags.
    /// `.biometryCurrentSet` invalidates when enrolled fingerprints change;
    /// `.userPresence` allows the system passcode/Touch ID fallback.
    static func makeAccessControl(policy: AccessPolicy) throws -> SecAccessControl {
        let flags: SecAccessControlCreateFlags
        switch policy {
        case .biometryCurrentSet:
            flags = [.biometryCurrentSet]
        case .userPresence:
            flags = [.userPresence]
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &error
        ) else {
            let message = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "unknown error"
            throw KeychainDesignError.accessControlCreationFailed(message)
        }
        return access
    }

    /// Stores a derived key in the data-protection keychain with biometric /
    /// user-presence access control. Not invoked in phase 2.
    static func storeDerivedKey(_ key: Data, account: String = KeychainDesign.account) throws {
        let access = try makeAccessControl(policy: .biometryCurrentSet)
        deleteDerivedKey(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: key,
            kSecAttrAccessControl as String: access,
            kSecUseDataProtectionKeychain as String: true,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainDesignError.unexpectedStatus(status)
        }
    }

    /// Reads the derived key after system user-presence authentication. The
    /// caller must keep it in memory for at most maxReuseWindowSeconds and
    /// zero/clear it afterwards. Not invoked in phase 2.
    static func loadDerivedKey(account: String = KeychainDesign.account) throws -> Data {
        let context = LAContext()
        context.localizedReason = "Unlock the approved Enpass agent vault session"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
            kSecUseDataProtectionKeychain as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainDesignError.unexpectedStatus(status)
        }
        return data
    }

    /// Removes the stored derived key (rollback/revoke path).
    static func deleteDerivedKey(account: String = KeychainDesign.account) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        _ = SecItemDelete(query as CFDictionary)
    }
}
