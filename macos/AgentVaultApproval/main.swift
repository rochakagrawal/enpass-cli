import Foundation
import LocalAuthentication

struct ApprovalRequest: Codable {
    let agent: String
    let cwd: String
    let uuid: String
    let title: String
    let field: String
    let env: String
    let reason: String
    let argv: [String]
    let timeout_seconds: Int
    let enables_real_vault: Bool?
}

struct ApprovalResponse: Codable {
    let approved: Bool
    let reason: String?
    let auth_method: String?
    let error_code: String?

    init(approved: Bool, reason: String? = nil, auth_method: String? = nil, error_code: String? = nil) {
        self.approved = approved
        self.reason = reason
        self.auth_method = auth_method
        self.error_code = error_code
    }
}

struct BatchExportItem: Codable {
    let slug: String
    let item_uuid: String
    let title: String
    let field: String
    let env: String
    let allowed_commands: [String]
    let timeout_seconds: Int
}

struct BatchExportApprovalRequest: Codable {
    let agent: String
    let destination: String
    let reason: String
    let cert_fingerprint: String
    let items: [BatchExportItem]
}

func validateRequest(_ req: ApprovalRequest) -> String? {
    let agent = req.agent.trimmingCharacters(in: .whitespacesAndNewlines)
    if agent.isEmpty || ["unknown", "(unknown agent)", "(unknown)"].contains(agent.lowercased()) {
        return "missing or unknown agent"
    }
    if req.uuid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing item uuid"
    }
    if req.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing item title"
    }
    if req.field.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing item field"
    }
    if req.env.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing environment variable name"
    }
    if req.reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing reason"
    }
    if req.cwd.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing working directory"
    }
    if req.argv.isEmpty || req.argv[0].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing command/argv"
    }
    if req.timeout_seconds <= 0 {
        return "invalid timeout"
    }
    return nil
}

func renderRequest(_ req: ApprovalRequest) -> String {
    let argvText = req.argv.enumerated().map { index, arg in
        "  [\(index)] \(arg)"
    }.joined(separator: "\n")
    let combinedVaultNotice: String
    if req.enables_real_vault == true {
        combinedVaultNotice = "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.\n\n"
    } else {
        combinedVaultNotice = ""
    }
    return """
    AGENT ASKING: \(req.agent)
    ITEM: \(req.title)
    ITEM UUID: \(req.uuid)
    FIELD: \(req.field)
    INJECT AS ENV VAR: \(req.env)
    REASON: \(req.reason)
    WORKING DIRECTORY: \(req.cwd)
    EXACT COMMAND / ARGV (no shell by default):
    \(argvText)
    TIMEOUT: \(req.timeout_seconds)s

    \(combinedVaultNotice)Residual risk: the approved command can still exfiltrate the injected secret via network, files, or encodings beyond masking. Masking is leakage reduction, not containment. Only approve requests you recognise.
    """
}

/// Text shown inside the single macOS Touch ID prompt.
func approvalPromptReason(for req: ApprovalRequest) -> String {
    let argvText = req.argv.enumerated().map { index, arg in
        "[\(index)] \(arg)"
    }.joined(separator: " ")
    var parts = [
        "Agent: \(req.agent)",
        "Item: \(req.title) [\(req.uuid)]",
        "Field: \(req.field)",
        "Env: \(req.env)",
        "Reason: \(req.reason)",
        "Cwd: \(req.cwd)",
        "Exact argv: \(argvText)",
        "Timeout: \(req.timeout_seconds)s",
    ]
    if req.enables_real_vault == true {
        parts.append("Approving also enables the real Enpass vault for this ONE opted-in item/request only.")
    }
    return parts.joined(separator: " | ")
}

func validateBatchExportRequest(_ req: BatchExportApprovalRequest) -> String? {
    let agent = req.agent.trimmingCharacters(in: .whitespacesAndNewlines)
    if agent.isEmpty || ["unknown", "(unknown agent)", "(unknown)"].contains(agent.lowercased()) {
        return "missing or unknown agent"
    }
    if req.destination.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing destination"
    }
    if req.reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing reason"
    }
    if !req.cert_fingerprint.hasPrefix("SHA256:") || req.cert_fingerprint.count < 20 {
        return "invalid certificate fingerprint"
    }
    if req.items.isEmpty {
        return "no opted-in items"
    }
    for item in req.items {
        if item.slug.isEmpty || item.item_uuid.isEmpty || item.title.isEmpty || item.field.isEmpty || item.env.isEmpty {
            return "opt-in item metadata incomplete"
        }
        if item.timeout_seconds <= 0 || item.allowed_commands.isEmpty {
            return "opt-in item timeout/commands invalid"
        }
    }
    return nil
}

func renderBatchExportRequest(_ req: BatchExportApprovalRequest) -> String {
    let itemsText = req.items.map { item in
        "  - \(item.title) [uuid: \(item.item_uuid)] / field \(item.field) -> env \(item.env) (slug \(item.slug).cms, timeout \(item.timeout_seconds)s, allowed: \(item.allowed_commands.joined(separator: ", ")))"
    }.joined(separator: "\n")
    return """
    AGENT ASKING: \(req.agent)
    DESTINATION: \(req.destination)
    CERT FINGERPRINT: \(req.cert_fingerprint)
    REASON: \(req.reason)
    OPTED-IN ITEMS/FIELDS (metadata only; \(req.items.count) total):
    \(itemsText)

    Approving performs ONE batch export: each secret is read on this Mac only after this Touch ID approval, encrypted per item with OpenSSL CMS to the Lightsail vault certificate, and written as <slug>.cms (0600) plus metadata-only manifest. Plaintext never leaves this Mac and is never written to chat/logs/plaintext files. Approve only if you recognise all items, destination and reason.
    """
}

func batchApprovalPromptReason(for req: BatchExportApprovalRequest) -> String {
    let itemsText = req.items.map { item in
        "\(item.title)/\(item.field)->\(item.env)"
    }.joined(separator: ", ")
    return "Agent: \(req.agent) | Destination: \(req.destination) | Reason: \(req.reason) | Items: \(itemsText) | Cert: \(req.cert_fingerprint) | One Touch ID approves this batch only."
}

func writeResponse(_ response: ApprovalResponse) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    if let data = try? encoder.encode(response), let text = String(data: data, encoding: .utf8) {
        FileHandle.standardOutput.write(Data((text + "\n").utf8))
    }
}

struct AuthOutcome {
    let approved: Bool
    let reason: String?
    let authMethod: String?
    let errorCode: String?
}

final class AuthOutcomeBox: @unchecked Sendable {
    private let lock = NSLock()
    private var approved = false
    private var reason: String?
    private var errorCode: String?

    func set(approved: Bool, reason: String?, errorCode: String?) {
        lock.lock()
        self.approved = approved
        self.reason = reason
        self.errorCode = errorCode
        lock.unlock()
    }

    func get() -> (Bool, String?, String?) {
        lock.lock()
        defer { lock.unlock() }
        return (approved, reason, errorCode)
    }
}

/// Map LocalAuthentication failures to a clear LAError name/code and exact
/// one-time remediation. Password fallback is never allowed in this flow.
func laErrorInfo(_ error: Error?) -> (code: String, message: String) {
    let nsError = error as NSError?
    let raw = nsError?.code ?? 0
    let detail = nsError?.localizedDescription ?? "unknown error"
    switch raw {
    case -1:
        return (
            "LAError.authenticationFailed (-1)",
            "Touch ID did not match. Retry once; password fallback is disabled in this biometric-only flow."
        )
    case -2:
        return ("LAError.userCancel (-2)", "Touch ID was cancelled by the user.")
    case -3:
        return ("LAError.userFallback (-3)", "Password fallback is disabled in this biometric-only flow. Retry with Touch ID.")
    case -4:
        return ("LAError.systemCancel (-4)", "Touch ID was cancelled by the system.")
    case -5:
        return (
            "LAError.passcodeNotSet (-5)",
            "No device passcode is set. Set/unlock this Mac with its login password once, then retry Touch ID."
        )
    case -6:
        return (
            "LAError.biometryNotAvailable (-6)",
            "Touch ID is not available on this Mac. Use a Mac with Touch ID/enable it once; password fallback is disabled."
        )
    case -7:
        return (
            "LAError.biometryNotEnrolled (-7)",
            "Touch ID is not enrolled. Enrol a fingerprint in System Settings > Touch ID & Password once, then retry."
        )
    case -8:
        return (
            "LAError.biometryLockout (-8)",
            "Touch ID is locked out. Unlock this Mac once with your login password, then retry Touch ID."
        )
    case -9:
        return ("LAError.appCancel (-9)", "Touch ID was cancelled by the app.")
    default:
        return ("LAError.unknown (\(raw))", "Touch ID failed: \(detail). Retry once; password fallback is disabled.")
    }
}

/// Exactly ONE user prompt: LAContext biometrics-only (no NSAlert, no password
/// fallback, no deviceOwnerAuthentication policy).
func authenticateUser(reason: String) -> AuthOutcome {
    let context = LAContext()
    context.localizedFallbackTitle = ""
    context.localizedCancelTitle = "Cancel"
    var policyError: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
        let info = laErrorInfo(policyError)
        return AuthOutcome(approved: false, reason: info.message, authMethod: nil, errorCode: info.code)
    }

    let semaphore = DispatchSemaphore(value: 0)
    let resultBox = AuthOutcomeBox()
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
        if success {
            resultBox.set(approved: true, reason: nil, errorCode: nil)
        } else {
            let info = laErrorInfo(error)
            resultBox.set(approved: false, reason: info.message, errorCode: info.code)
        }
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 120) == .timedOut {
        return AuthOutcome(
            approved: false,
            reason: "Touch ID timed out waiting for the user.",
            authMethod: nil,
            errorCode: "LAError.timeout (-1004)"
        )
    }
    let (approved, failureReason, errorCode) = resultBox.get()
    if approved {
        return AuthOutcome(approved: true, reason: nil, authMethod: "biometrics", errorCode: nil)
    }
    return AuthOutcome(approved: false, reason: failureReason, authMethod: nil, errorCode: errorCode)
}

func argumentValue(_ flag: String, in args: [String]) -> String? {
    for (index, arg) in args.enumerated() {
        if arg == flag, index + 1 < args.count {
            return args[index + 1]
        }
        if arg.hasPrefix(flag + "=") {
            return String(arg.dropFirst(flag.count + 1))
        }
    }
    return nil
}

func dummySelfTestRequest() -> ApprovalRequest {
    ApprovalRequest(
        agent: "opencode-mac-session (dummy self-test)",
        cwd: "/tmp/dummy-project",
        uuid: "dummy-uuid",
        title: "Dummy API",
        field: "password",
        env: "DUMMY_API_KEY",
        reason: "Airlabs API test call (dummy self-test)",
        argv: ["/usr/bin/python3", "-c", "print('dummy self-test only')"],
        timeout_seconds: 120,
        enables_real_vault: true
    )
}

func runSelfTest(_ args: [String]) -> Int32 {
    let request = dummySelfTestRequest()
    if let validationError = validateRequest(request) {
        fputs("self-test failed: dummy request rejected: \(validationError)\n", stderr)
        return 1
    }
    let rendered = renderRequest(request)
    for expected in [
        request.agent,
        request.title,
        request.uuid,
        request.field,
        request.env,
        request.reason,
        request.cwd,
        request.argv[0],
        request.argv[2],
        "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.",
    ] {
        guard rendered.contains(expected) else {
            fputs("self-test failed: rendered request missing \(expected)\n", stderr)
            return 1
        }
    }
    let promptReason = approvalPromptReason(for: request)
    for expected in [
        "Agent: \(request.agent)",
        "Item: \(request.title) [\(request.uuid)]",
        "Field: \(request.field)",
        "Env: \(request.env)",
        "Reason: \(request.reason)",
        "Cwd: \(request.cwd)",
        "Exact argv: [0] \(request.argv[0])",
        "Timeout: \(request.timeout_seconds)s",
        "ONE opted-in item/request only",
    ] {
        guard promptReason.contains(expected) else {
            fputs("self-test failed: Touch ID prompt reason missing \(expected)\n", stderr)
            return 1
        }
    }
    // Verify validation fails closed when required fields are missing.
    let missingAgent = ApprovalRequest(
        agent: "", cwd: request.cwd, uuid: request.uuid, title: request.title,
        field: request.field, env: request.env, reason: request.reason,
        argv: request.argv, timeout_seconds: request.timeout_seconds,
        enables_real_vault: request.enables_real_vault
    )
    if validateRequest(missingAgent) == nil {
        fputs("self-test failed: missing agent was accepted\n", stderr)
        return 1
    }
    do {
        // Exercise SecAccessControl object creation only; never touches a
        // Keychain item and stores no secret.
        _ = try KeychainDesign.makeAccessControl(policy: .biometryCurrentSet)
        _ = try KeychainDesign.makeAccessControl(policy: .userPresence)
    } catch {
        fputs("self-test failed: \(error)\n", stderr)
        return 1
    }
    if let outputPath = argumentValue("--render-out", in: args) {
        do {
            try (rendered + "\n").write(toFile: outputPath, atomically: true, encoding: .utf8)
        } catch {
            fputs("self-test failed: could not write rendered text: \(error)\n", stderr)
            return 1
        }
    }
    let dummyBatch = BatchExportApprovalRequest(
        agent: "Muse VM/Lightsail (dummy self-test)",
        destination: "Lightsail /home/ubuntu/.agent-vault/*.cms",
        reason: "Opt-in Enpass export for Muse VM/Lightsail (dummy self-test)",
        cert_fingerprint: "SHA256:0000000000000000000000000000000000000000000000000000000000000000",
        items: [
            BatchExportItem(
                slug: "dummy-api-password",
                item_uuid: "dummy-uuid",
                title: "Dummy API",
                field: "password",
                env: "DUMMY_API_KEY",
                allowed_commands: ["/opt/homebrew/bin/python3"],
                timeout_seconds: 30
            )
        ]
    )
    if let batchError = validateBatchExportRequest(dummyBatch) {
        fputs("self-test failed: dummy batch rejected: \(batchError)\n", stderr)
        return 1
    }
    let renderedBatch = renderBatchExportRequest(dummyBatch)
    for expected in [
        "AGENT ASKING: Muse VM/Lightsail (dummy self-test)",
        "DESTINATION: Lightsail /home/ubuntu/.agent-vault/*.cms",
        "CERT FINGERPRINT: SHA256:",
        "Dummy API",
        "DUMMY_API_KEY",
        "ONE batch export",
    ] {
        guard renderedBatch.contains(expected) else {
            fputs("self-test failed: batch render missing \(expected)\n", stderr)
            return 1
        }
    }
    let batchPrompt = batchApprovalPromptReason(for: dummyBatch)
    for expected in ["Agent: Muse VM/Lightsail (dummy self-test)", "Destination: Lightsail", "Dummy API/password->DUMMY_API_KEY"] {
        guard batchPrompt.contains(expected) else {
            fputs("self-test failed: batch Touch ID prompt reason missing \(expected)\n", stderr)
            return 1
        }
    }
    if let batchOut = argumentValue("--batch-render-out", in: args) {
        do {
            try (renderedBatch + "\n").write(toFile: batchOut, atomically: true, encoding: .utf8)
        } catch {
            fputs("self-test failed: could not write batch render: \(error)\n", stderr)
            return 1
        }
    }
    print("self-test ok: biometric-only single prompt reason, approval rendering, batch export rendering and SecAccessControl design")
    return 0
}

func runApproval() -> Int32 {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    let request: ApprovalRequest
    do {
        request = try JSONDecoder().decode(ApprovalRequest.self, from: input)
    } catch {
        fputs("invalid approval request JSON: \(error)\n", stderr)
        return 2
    }
    if let validationError = validateRequest(request) {
        fputs("invalid approval request: \(validationError)\n", stderr)
        return 2
    }
    let outcome = authenticateUser(reason: approvalPromptReason(for: request))
    writeResponse(ApprovalResponse(
        approved: outcome.approved,
        reason: outcome.reason,
        auth_method: outcome.authMethod,
        error_code: outcome.errorCode
    ))
    return 0
}

func runBatchExportApproval() -> Int32 {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    let request: BatchExportApprovalRequest
    do {
        request = try JSONDecoder().decode(BatchExportApprovalRequest.self, from: input)
    } catch {
        fputs("invalid batch export approval request JSON: \(error)\n", stderr)
        return 2
    }
    if let validationError = validateBatchExportRequest(request) {
        fputs("invalid batch export approval request: \(validationError)\n", stderr)
        return 2
    }
    let outcome = authenticateUser(reason: batchApprovalPromptReason(for: request))
    writeResponse(ApprovalResponse(
        approved: outcome.approved,
        reason: outcome.reason,
        auth_method: outcome.authMethod,
        error_code: outcome.errorCode
    ))
    return 0
}

let arguments = CommandLine.arguments
if arguments.contains("--self-test") {
    exit(runSelfTest(arguments))
} else if arguments.contains("--batch-export") {
    exit(runBatchExportApproval())
} else {
    exit(runApproval())
}
