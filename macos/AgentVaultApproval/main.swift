import AppKit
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

func writeResponse(_ response: ApprovalResponse) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    if let data = try? encoder.encode(response), let text = String(data: data, encoding: .utf8) {
        FileHandle.standardOutput.write(Data((text + "\n").utf8))
    }
}

final class AuthResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    private var message: String?

    func set(_ newValue: Bool, message: String?) {
        lock.lock()
        value = newValue
        self.message = message
        lock.unlock()
    }

    func get() -> (Bool, String?) {
        lock.lock()
        defer { lock.unlock() }
        return (value, message)
    }
}

func authenticateUser(reason: String) -> (Bool, String?) {
    let context = LAContext()
    var policyError: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
        return (false, "deviceOwnerAuthentication unavailable: \(policyError?.localizedDescription ?? "unknown error")")
    }
    let semaphore = DispatchSemaphore(value: 0)
    let resultBox = AuthResultBox()
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
        resultBox.set(success, message: error?.localizedDescription)
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 120) == .timedOut {
        return (false, "authentication timed out")
    }
    let (success, message) = resultBox.get()
    if success {
        return (true, nil)
    }
    return (false, message ?? "authentication failed or cancelled")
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
    if let batchOut = argumentValue("--batch-render-out", in: args) {
        do {
            try (renderedBatch + "\n").write(toFile: batchOut, atomically: true, encoding: .utf8)
        } catch {
            fputs("self-test failed: could not write batch render: \(error)\n", stderr)
            return 1
        }
    }
    print("self-test ok: approval rendering, batch export rendering and SecAccessControl design")
    return 0
}

func makeDetailView(text: String) -> NSView {
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 680, height: 380))
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = false
    scroll.borderType = .bezelBorder
    scroll.drawsBackground = true

    let textView = NSTextView(frame: scroll.bounds)
    textView.isEditable = false
    textView.isSelectable = true
    textView.drawsBackground = false
    textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    textView.string = text
    textView.textContainerInset = NSSize(width: 8, height: 8)
    textView.isVerticallyResizable = true
    textView.isHorizontallyResizable = false
    textView.autoresizingMask = [.width]
    textView.textContainer?.widthTracksTextView = true
    textView.textContainer?.containerSize = NSSize(width: scroll.contentSize.width, height: .greatestFiniteMagnitude)
    scroll.documentView = textView
    return scroll
}

func showAlert(messageText: String, informativeText: String, detailText: String) -> Bool {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)

    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = messageText
    alert.informativeText = informativeText
    alert.accessoryView = makeDetailView(text: detailText)
    alert.addButton(withTitle: "Approve with Touch ID")
    alert.addButton(withTitle: "Deny")
    return alert.runModal() == .alertFirstButtonReturn
}

func showApprovalAlert(for request: ApprovalRequest) -> Bool {
    return showAlert(
        messageText: "Approve agent vault request?",
        informativeText: "Review all request details below before choosing Approve with Touch ID.",
        detailText: renderRequest(request)
    )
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

    guard showApprovalAlert(for: request) else {
        writeResponse(ApprovalResponse(approved: false, reason: "user denied"))
        return 0
    }

    let reason = "Approve \(request.agent) access to \(request.title) [\(request.uuid)] field \(request.field) for command \(request.argv.first ?? "?")"
    let (approved, failureReason) = authenticateUser(reason: reason)
    writeResponse(ApprovalResponse(approved: approved, reason: failureReason))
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

    guard showAlert(
        messageText: "Approve one-time encrypted batch export?",
        informativeText: "Review every opted-in item, destination, reason and cert fingerprint before choosing Approve with Touch ID.",
        detailText: renderBatchExportRequest(request)
    ) else {
        writeResponse(ApprovalResponse(approved: false, reason: "user denied"))
        return 0
    }

    let reason = "Approve batch CMS export to \(request.destination) for \(request.items.count) opted-in item(s) as \(request.agent)"
    let (approved, failureReason) = authenticateUser(reason: reason)
    writeResponse(ApprovalResponse(approved: approved, reason: failureReason))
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
