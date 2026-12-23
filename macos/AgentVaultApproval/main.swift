import AppKit
import Foundation
import LocalAuthentication

struct ApprovalRequest: Codable {
    let agent: String?
    let cwd: String?
    let uuid: String
    let title: String?
    let field: String
    let env: String
    let reason: String
    let argv: [String]
    let timeout_seconds: Int
}

struct ApprovalResponse: Codable {
    let approved: Bool
    let reason: String?
}

func renderRequest(_ req: ApprovalRequest) -> String {
    let agent = req.agent?.isEmpty == false ? req.agent! : "(unknown agent)"
    let title = req.title?.isEmpty == false ? req.title! : "(untitled)"
    let cwd = req.cwd?.isEmpty == false ? req.cwd! : "(inherited)"
    let argvText = req.argv.enumerated().map { index, arg in
        "  [\(index)] \(arg)"
    }.joined(separator: "\n")
    return """
    Agent: \(agent)
    Item: \(title) [uuid: \(req.uuid)]
    Field: \(req.field)
    Inject as env var: \(req.env)
    Reason: \(req.reason)
    Working directory: \(cwd)
    Exact argv (no shell by default):
    \(argvText)
    Timeout: \(req.timeout_seconds)s

    Residual risk: the approved command can still exfiltrate the injected secret via network, files, or encodings beyond masking. Masking is leakage reduction, not containment. Only approve requests you recognise.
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
    func set(_ newValue: Bool) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
    func get() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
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
    var authMessage: String?
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
        resultBox.set(success)
        if let error = error {
            authMessage = error.localizedDescription
        }
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 120) == .timedOut {
        return (false, "authentication timed out")
    }
    if resultBox.get() {
        return (true, nil)
    }
    return (false, authMessage ?? "authentication failed or cancelled")
}

func runSelfTest() -> Int32 {
    let sample = """
    {"agent":"muse","cwd":"/tmp/project","uuid":"dummy-uuid","title":"Dummy API","field":"password","env":"DUMMY_API_KEY","reason":"run dummy self-test","argv":["python3","-c","print(1)"],"timeout_seconds":120}
    """
    do {
        let request = try JSONDecoder().decode(ApprovalRequest.self, from: Data(sample.utf8))
        let rendered = renderRequest(request)
        for expected in ["muse", "Dummy API", "dummy-uuid", "password", "DUMMY_API_KEY", "run dummy self-test", "/tmp/project", "python3"] {
            guard rendered.contains(expected) else {
                fputs("self-test failed: rendered request missing \(expected)\n", stderr)
                return 1
            }
        }
        // Exercise SecAccessControl object creation only; never touches a
        // Keychain item and stores no secret.
        _ = try KeychainDesign.makeAccessControl(policy: .biometryCurrentSet)
        _ = try KeychainDesign.makeAccessControl(policy: .userPresence)
        print("self-test ok: approval rendering and SecAccessControl design")
        return 0
    } catch {
        fputs("self-test failed: \(error)\n", stderr)
        return 1
    }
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

    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)

    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = "Approve agent vault request?"
    alert.informativeText = renderRequest(request)
    alert.addButton(withTitle: "Approve with Touch ID")
    alert.addButton(withTitle: "Deny")

    let response = alert.runModal()
    guard response == .alertFirstButtonReturn else {
        writeResponse(ApprovalResponse(approved: false, reason: "user denied"))
        return 0
    }

    let title = request.title?.isEmpty == false ? request.title! : request.uuid
    let reason = "Approve \(request.agent ?? "agent") access to \(title) field \(request.field) for command \(request.argv.first ?? "?")"
    let (approved, failureReason) = authenticateUser(reason: reason)
    writeResponse(ApprovalResponse(approved: approved, reason: failureReason))
    return 0
}

if CommandLine.arguments.contains("--self-test") {
    exit(runSelfTest())
} else {
    exit(runApproval())
}
