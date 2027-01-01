import AppKit
import Foundation
import LocalAuthentication

struct ApprovalRequest: Codable {
    let agent: String
    // Command requests require non-empty cwd/env/argv during validation.
    // Website-login requests do not use them, so tolerate explicit null or
    // missing keys here and keep the strict checks in validateRequest.
    let cwd: String?
    let uuid: String
    let title: String
    let field: String
    let env: String?
    let reason: String
    let argv: [String]?
    let timeout_seconds: Int
    let enables_real_vault: Bool?
    // Website-login approval context (kind == "website_login"). Metadata only;
    // no username or password value is ever sent to the approval helper.
    let kind: String?
    let site_origin: String?
    let action: String?
    let username_field: String?
    let password_field: String?
    let request_id: String?
    let submit: Bool?
    let fill_field: String?
    let target_field: String?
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
    // Unified Remote Vault rows (optional for legacy payload compatibility):
    // kind is "api_key" or "website_login"; bundle is "cms" or "avb".
    var kind: String? = nil
    var origin: String? = nil
    var bundle: String? = nil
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
    if agent != "Muse" && agent != "OpenCode" {
        return "agent not allowed: only Muse and OpenCode may request credentials"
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
    if req.reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing reason"
    }
    if req.kind == "website_login" {
        guard let rawOrigin = req.site_origin?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawOrigin.isEmpty,
              let originURL = URL(string: rawOrigin),
              let scheme = originURL.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = originURL.host, !host.isEmpty,
              originURL.path.isEmpty || originURL.path == "/",
              originURL.query == nil, originURL.fragment == nil,
              originURL.user == nil else {
            return "missing or invalid website origin"
        }
        if scheme == "http" {
            let loopback = ["localhost", "127.0.0.1", "::1"].contains(host.lowercased())
            if !loopback {
                return "website origin must use https (http only for local dummy page)"
            }
        }
        if (req.action ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "missing website-login action"
        }
        if (req.username_field ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            (req.password_field ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "missing website-login field metadata"
        }
        return nil
    }
    if (req.env ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing environment variable name"
    }
    if (req.cwd ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        return "missing working directory"
    }
    guard let argv = req.argv, !argv.isEmpty,
          !argv[0].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        return "missing command/argv"
    }
    if req.timeout_seconds <= 0 {
        return "invalid timeout"
    }
    return nil
}

func singleLine(_ text: String) -> String {
    text.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
}

/// Keep the system Touch ID prompt short: name the item first, then only a
/// compact purpose. Full context is shown in the wide approval window first.
func shortenedPromptPurpose(_ text: String, maxCharacters: Int = 90) -> String {
    let cleaned = singleLine(text)
    if cleaned.count <= maxCharacters {
        return cleaned
    }
    let end = cleaned.index(cleaned.startIndex, offsetBy: maxCharacters)
    let prefix = cleaned[..<end]
    if let lastSpace = prefix.lastIndex(of: " "), prefix.distance(from: prefix.startIndex, to: lastSpace) > maxCharacters / 2 {
        return String(prefix[..<lastSpace]) + "…"
    }
    return String(prefix) + "…"
}

func renderRequestDetails(_ req: ApprovalRequest) -> String {
    if req.kind == "website_login" {
        let willSubmit = req.submit == true
        let submitLine = willSubmit
            ? "SUBMIT: YES — approving will log you in: it fills the login and submits the login form (will log in; completes sign-in)."
            : "SUBMIT: NO — fill only; no login form is submitted."
        let fieldLine: String
        if let fillField = req.fill_field, !fillField.isEmpty {
            var target = ""
            if let targetField = req.target_field, !targetField.isEmpty {
                target = " (page field \(targetField))"
            }
            fieldLine = "FIELD TO FILL: \(fillField)\(target)"
        } else {
            fieldLine = "USERNAME FIELD (metadata): \(req.username_field ?? "")\nPASSWORD FIELD (metadata): \(req.password_field ?? "")"
        }
        let actionLine = willSubmit
            ? "The login is read in memory only after Touch ID approval and written directly into the active browser tab matching the exact site origin above, then the approved login form is submitted to complete sign-in. Values are never shown to the agent, returned in tool output, written to audit/logs, clipboard, files, argv or environment variables."
            : "The login is read in memory only after Touch ID approval and written directly into the active browser tab matching the exact site origin above. Values are never shown to the agent, returned in tool output, written to audit/logs, clipboard, files, argv or environment variables. No auto-submit: you still click the site's own Sign in button."
        return """
        SITE ORIGIN: \(req.site_origin ?? "")
        ACTION: \(req.action ?? "")
        ITEM UUID: \(req.uuid)
        \(fieldLine)
        \(submitLine)
        REQUEST ID: \(req.request_id ?? "")

        \(actionLine)

        Residual risk: after injection the password exists in the page DOM and browser memory; page scripts, a compromised website, malicious extension or screen/DevTools access could observe it. Do not approve in an agent-controlled/headless browser session.
        """
    }
    let argv = req.argv ?? []
    let argvText = argv.enumerated().map { index, arg in
        "  [\(index)] \(arg)"
    }.joined(separator: "\n")
    return """
    ITEM UUID: \(req.uuid)
    FIELD: \(req.field)
    INJECT AS ENV VAR: \(req.env ?? "")
    WORKING DIRECTORY: \(req.cwd ?? "")
    TIMEOUT: \(req.timeout_seconds)s

    EXACT COMMAND / ARGV (no shell by default):
    \(argvText)

    Residual risk: the approved command can still exfiltrate the injected secret via network, files, or encodings beyond masking. Masking is leakage reduction, not containment. Only approve requests you recognise.
    """
}

func renderRequest(_ req: ApprovalRequest) -> String {
    let combinedVaultNotice: String
    if req.enables_real_vault == true {
        combinedVaultNotice = "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.\n\n"
    } else {
        combinedVaultNotice = ""
    }
    return """
    AGENT ASKING: \(req.agent)
    ITEM: \(req.title)
    REASON: \(req.reason)
    \(renderRequestDetails(req))

    \(combinedVaultNotice)
    """
}

/// Short text shown inside the single macOS Touch ID prompt: item + purpose
/// first. Never put argv/cwd/UUID details in the system prompt; they belong in
/// the wide approval window before Touch ID.
func approvalPromptReason(for req: ApprovalRequest) -> String {
    let title = singleLine(req.title)
    let purpose = shortenedPromptPurpose(req.reason)
    if req.kind == "website_login" {
        let host = URL(string: req.site_origin ?? "")?.host ?? singleLine(req.site_origin ?? "")
        return "Use \(title) on \(host)? \(purpose)"
    }
    if req.enables_real_vault == true {
        return "Use \(title)? \(purpose) (enables real vault for this request only)"
    }
    return "Use \(title)? \(purpose)"
}

func approvalNotice(for req: ApprovalRequest) -> String? {
    var parts: [String] = []
    if req.kind == "website_login" {
        let origin = req.site_origin ?? "the approved site"
        if req.submit == true {
            parts.append("Browser login: the username and password go directly into the active browser tab for \(origin) and the login form WILL be submitted to log you in. Values are never shown to the agent or written to logs.")
        } else if let fillField = req.fill_field, !fillField.isEmpty {
            parts.append("Browser field fill: \(fillField) goes directly into the specified page field for \(origin). This does not submit the login form.")
        } else {
            parts.append("Browser fill only: the username and password go directly into the active browser tab for \(origin) and are never shown to the agent or written to logs. No submit.")
        }
    }
    if req.enables_real_vault == true {
        parts.append("Approving also enables the real Enpass vault adapter for this one opted-in item/request only.")
    }
    if parts.isEmpty { return nil }
    return parts.joined(separator: " ")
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
        let kind = (item.kind ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !kind.isEmpty && kind != "website_login" && kind != "api_key" {
            return "opt-in item kind invalid"
        }
        if item.slug.isEmpty || item.item_uuid.isEmpty || item.title.isEmpty || item.field.isEmpty {
            return "opt-in item metadata incomplete"
        }
        if kind == "website_login" {
            // Website-login ".avb" rows carry an exact origin instead of
            // env/allowed_commands/timeout; fill+submit only, never executed.
            if (item.origin ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return "website login item origin required"
            }
            if !(item.bundle ?? "avb").isEmpty && (item.bundle ?? "") != "avb" {
                return "website login item bundle must be avb"
            }
        } else {
            if item.env.isEmpty {
                return "opt-in item metadata incomplete"
            }
            if item.timeout_seconds <= 0 || item.allowed_commands.isEmpty {
                return "opt-in item timeout/commands invalid"
            }
        }
    }
    return nil
}

func renderBatchExportRequest(_ req: BatchExportApprovalRequest) -> String {
    let itemsText = req.items.map { item -> String in
        let kind = item.kind ?? ""
        if kind == "website_login" {
            return "  - \(item.title) [uuid: \(item.item_uuid)] / website login for \(item.origin ?? "") -> .avb bundle \(item.slug) (fill+submit only; sealed by enpass-agent-sync-export after approval)"
        }
        if (item.bundle ?? "") == "avb" {
            return "  - \(item.title) [uuid: \(item.item_uuid)] / field \(item.field) -> env \(item.env) (.avb bundle \(item.slug), timeout \(item.timeout_seconds)s, allowed: \(item.allowed_commands.joined(separator: ", ")))"
        }
        return "  - \(item.title) [uuid: \(item.item_uuid)] / field \(item.field) -> env \(item.env) (slug \(item.slug).cms, timeout \(item.timeout_seconds)s, allowed: \(item.allowed_commands.joined(separator: ", ")))"
    }.joined(separator: "\n")
    return """
    AGENT ASKING: \(req.agent)
    DESTINATION: \(req.destination)
    CERT FINGERPRINT: \(req.cert_fingerprint)
    REASON: \(req.reason)
    OPTED-IN ITEMS/FIELDS (metadata only; \(req.items.count) total):
    \(itemsText)

    Approving performs ONE batch approval for every item above: each ".cms" secret is read on this Mac only after this Touch ID approval, encrypted per item with OpenSSL CMS to the Lightsail vault certificate, and written as <slug>.cms (0600) plus metadata-only manifest; each ".avb" item is then sealed by enpass-agent-sync-export on this Mac, which does its own Touch ID vault unlock per item (deny that unlock and only that item is skipped). Plaintext never leaves this Mac and is never written to chat/logs/plaintext files. Approve only if you recognise all items, destination and reason.
    """
}

func batchApprovalPromptReason(for req: BatchExportApprovalRequest) -> String {
    let count = req.items.count
    let noun = count == 1 ? "item" : "items"
    let purpose = shortenedPromptPurpose(req.reason)
    return "Export \(count) \(noun) to \(singleLine(req.destination))? \(purpose)"
}

enum ApprovalWindowResult {
    case approve
    case deny
}

final class ApprovalWindowController: NSObject, NSWindowDelegate {
    var result: ApprovalWindowResult = .deny
    var finished = false

    @objc func approvePressed(_ sender: Any?) {
        guard !finished else { return }
        finished = true
        result = .approve
        NSApp.stopModal()
    }

    @objc func denyPressed(_ sender: Any?) {
        guard !finished else { return }
        finished = true
        result = .deny
        NSApp.stopModal()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if !finished {
            finished = true
            result = .deny
            NSApp.stopModal()
        }
        return true
    }
}

final class ApprovalBackgroundView: NSView {
    override func draw(_ dirtyRect: NSRect) {
        NSColor.windowBackgroundColor.setFill()
        bounds.fill()
    }
}

func makeWrappingLabel(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
    let label = NSTextField(wrappingLabelWithString: text)
    label.font = NSFont.systemFont(ofSize: size, weight: weight)
    label.textColor = color
    label.maximumNumberOfLines = 0
    label.lineBreakMode = .byWordWrapping
    label.isSelectable = false
    label.translatesAutoresizingMaskIntoConstraints = false
    label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    return label
}

func makeNoticeBanner(_ text: String) -> NSView {
    let banner = NSView()
    banner.translatesAutoresizingMaskIntoConstraints = false
    banner.wantsLayer = true
    banner.layer?.cornerRadius = 8
    banner.layer?.backgroundColor = NSColor.systemOrange.withAlphaComponent(0.12).cgColor
    banner.layer?.borderWidth = 1
    banner.layer?.borderColor = NSColor.systemOrange.withAlphaComponent(0.55).cgColor
    let label = makeWrappingLabel(text, size: 13, weight: .semibold, color: .labelColor)
    banner.addSubview(label)
    NSLayoutConstraint.activate([
        label.leadingAnchor.constraint(equalTo: banner.leadingAnchor, constant: 12),
        label.trailingAnchor.constraint(equalTo: banner.trailingAnchor, constant: -12),
        label.topAnchor.constraint(equalTo: banner.topAnchor, constant: 9),
        label.bottomAnchor.constraint(equalTo: banner.bottomAnchor, constant: -9),
    ])
    return banner
}

func makeDetailsScrollView(_ details: String) -> NSScrollView {
    let scroll = NSScrollView()
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.borderType = .lineBorder
    scroll.drawsBackground = true
    scroll.backgroundColor = .textBackgroundColor
    scroll.setContentHuggingPriority(.defaultLow, for: .vertical)
    scroll.setContentCompressionResistancePriority(.defaultLow, for: .vertical)

    let textView = NSTextView(frame: NSRect(x: 0, y: 0, width: 760, height: 260))
    textView.isEditable = false
    textView.isSelectable = true
    textView.drawsBackground = true
    textView.backgroundColor = .textBackgroundColor
    textView.textColor = .labelColor
    textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    textView.textContainerInset = NSSize(width: 10, height: 10)
    textView.isVerticallyResizable = true
    textView.isHorizontallyResizable = false
    textView.autoresizingMask = [.width]
    textView.minSize = NSSize(width: 0, height: 0)
    textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
    textView.textContainer?.widthTracksTextView = true
    textView.textContainer?.containerSize = NSSize(width: 0, height: CGFloat.greatestFiniteMagnitude)
    textView.string = details
    scroll.documentView = textView
    return scroll
}

/// Wide, readable approval window shown BEFORE Touch ID. It contains the full
/// request context (item, reason, agent, exact command in scrollable details)
/// and only two choices: Approve with Touch ID / Deny.
func makeApprovalContentView(itemTitle: String, reason: String, agent: String, details: String, notice: String?, controller: ApprovalWindowController, siteOrigin: String? = nil) -> NSView {
    let root = ApprovalBackgroundView(frame: NSRect(x: 0, y: 0, width: 860, height: 640))
    root.autoresizingMask = [.width, .height]

    let stack = NSStackView()
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 10
    stack.translatesAutoresizingMaskIntoConstraints = false
    root.addSubview(stack)
    NSLayoutConstraint.activate([
        stack.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 28),
        stack.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -28),
        stack.topAnchor.constraint(equalTo: root.topAnchor, constant: 24),
        stack.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -22),
    ])

    func addFullWidth(_ view: NSView, spacingAfter: CGFloat? = nil) {
        stack.addArrangedSubview(view)
        view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        if let spacingAfter {
            stack.setCustomSpacing(spacingAfter, after: view)
        }
    }

    let eyebrow = makeWrappingLabel("AGENT VAULT APPROVAL REQUEST", size: 11, weight: .bold, color: .secondaryLabelColor)
    addFullWidth(eyebrow, spacingAfter: 2)

    let titleLabel = makeWrappingLabel(singleLine(itemTitle), size: 30, weight: .bold)
    titleLabel.setContentCompressionResistancePriority(.required, for: .vertical)
    addFullWidth(titleLabel, spacingAfter: 8)

    if let siteOrigin, !siteOrigin.isEmpty {
        let originCaption = makeWrappingLabel("SITE ORIGIN (exact match required)", size: 11, weight: .bold, color: .secondaryLabelColor)
        addFullWidth(originCaption, spacingAfter: 0)
        let originLabel = makeWrappingLabel(siteOrigin, size: 20, weight: .bold, color: .systemBlue)
        originLabel.setContentCompressionResistancePriority(.required, for: .vertical)
        addFullWidth(originLabel, spacingAfter: 8)
    }

    let purposeCaption = makeWrappingLabel("PURPOSE", size: 11, weight: .bold, color: .secondaryLabelColor)
    addFullWidth(purposeCaption, spacingAfter: 0)

    let reasonLabel = makeWrappingLabel(reason, size: 17, weight: .medium)
    reasonLabel.setContentCompressionResistancePriority(.required, for: .vertical)
    addFullWidth(reasonLabel, spacingAfter: 6)

    let agentCaption = makeWrappingLabel("AGENT", size: 11, weight: .bold, color: .secondaryLabelColor)
    agentCaption.setContentHuggingPriority(.required, for: .horizontal)
    let agentValue = makeWrappingLabel(singleLine(agent), size: 14, weight: .medium)
    let agentRow = NSStackView(views: [agentCaption, agentValue])
    agentRow.orientation = .horizontal
    agentRow.alignment = .firstBaseline
    agentRow.spacing = 10
    agentRow.translatesAutoresizingMaskIntoConstraints = false
    agentCaption.widthAnchor.constraint(equalToConstant: 64).isActive = true
    addFullWidth(agentRow, spacingAfter: 4)

    if let notice, !notice.isEmpty {
        let banner = makeNoticeBanner(notice)
        addFullWidth(banner, spacingAfter: 4)
    }

    let detailsCaption = makeWrappingLabel("DETAILS — exact command and full context", size: 11, weight: .bold, color: .secondaryLabelColor)
    addFullWidth(detailsCaption, spacingAfter: 0)

    let detailsScroll = makeDetailsScrollView(details)
    addFullWidth(detailsScroll, spacingAfter: 8)
    detailsScroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 190).isActive = true

    let spacer = NSView()
    spacer.translatesAutoresizingMaskIntoConstraints = false
    spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

    let denyButton = NSButton(title: "Deny", target: controller, action: #selector(ApprovalWindowController.denyPressed(_:)))
    denyButton.bezelStyle = .rounded
    denyButton.controlSize = .large
    denyButton.keyEquivalent = "\u{1b}"
    denyButton.setContentHuggingPriority(.required, for: .horizontal)

    let approveButton = NSButton(title: "Approve with Touch ID", target: controller, action: #selector(ApprovalWindowController.approvePressed(_:)))
    approveButton.bezelStyle = .rounded
    approveButton.controlSize = .large
    approveButton.keyEquivalent = "\r"
    approveButton.setContentHuggingPriority(.required, for: .horizontal)
    approveButton.setAccessibilityIdentifier("approve-with-touch-id")
    denyButton.setAccessibilityIdentifier("deny")

    let buttonRow = NSStackView(views: [spacer, denyButton, approveButton])
    buttonRow.orientation = .horizontal
    buttonRow.alignment = .centerY
    buttonRow.spacing = 10
    buttonRow.translatesAutoresizingMaskIntoConstraints = false
    addFullWidth(buttonRow, spacingAfter: 0)

    return root
}

func makeApprovalWindow(itemTitle: String, reason: String, agent: String, details: String, notice: String?, siteOrigin: String? = nil) -> (NSWindow, ApprovalWindowController) {
    let controller = ApprovalWindowController()
    let content = makeApprovalContentView(itemTitle: itemTitle, reason: reason, agent: agent, details: details, notice: notice, controller: controller, siteOrigin: siteOrigin)
    let window = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 860, height: 640),
        styleMask: [.titled, .closable, .miniaturizable, .resizable],
        backing: .buffered,
        defer: false
    )
    window.title = "Agent Vault Approval"
    window.isReleasedWhenClosed = false
    window.contentMinSize = NSSize(width: 720, height: 560)
    window.contentView = content
    window.delegate = controller
    window.center()
    return (window, controller)
}

/// Show the approval window and wait for the user's explicit Approve or Deny.
/// Returning .deny covers Deny, window close, and any non-approval path.
func showApprovalWindow(itemTitle: String, reason: String, agent: String, details: String, notice: String?, siteOrigin: String? = nil) -> ApprovalWindowResult {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let (window, controller) = makeApprovalWindow(itemTitle: itemTitle, reason: reason, agent: agent, details: details, notice: notice, siteOrigin: siteOrigin)
    app.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
    app.runModal(for: window)
    controller.finished = true
    window.orderOut(nil)
    window.close()
    return controller.result
}

func writePreviewPNG(itemTitle: String, reason: String, agent: String, details: String, notice: String?, to path: String, siteOrigin: String? = nil) -> Error? {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)
    let content = makeApprovalContentView(itemTitle: itemTitle, reason: reason, agent: agent, details: details, notice: notice, controller: ApprovalWindowController(), siteOrigin: siteOrigin)
    content.frame = NSRect(x: 0, y: 0, width: 860, height: 640)
    content.layoutSubtreeIfNeeded()
    content.displayIfNeeded()
    guard let rep = content.bitmapImageRepForCachingDisplay(in: content.bounds) else {
        return NSError(domain: "AgentVaultApproval", code: 1, userInfo: [NSLocalizedDescriptionKey: "could not allocate bitmap for UI preview"])
    }
    content.cacheDisplay(in: content.bounds, to: rep)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        return NSError(domain: "AgentVaultApproval", code: 2, userInfo: [NSLocalizedDescriptionKey: "could not encode UI preview PNG"])
    }
    do {
        try png.write(to: URL(fileURLWithPath: path))
    } catch {
        return error
    }
    return nil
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
        agent: "OpenCode",
        cwd: "/tmp/dummy-project",
        uuid: "dummy-uuid",
        title: "Dummy API",
        field: "password",
        env: "DUMMY_API_KEY",
        reason: "Airlabs API test call (dummy self-test)",
        argv: ["/usr/bin/python3", "-c", "print('dummy self-test only')"],
        timeout_seconds: 120,
        enables_real_vault: true,
        kind: nil, site_origin: nil, action: nil,
        username_field: nil, password_field: nil, request_id: nil,
        submit: nil, fill_field: nil, target_field: nil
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
        request.env ?? "",
        request.reason,
        request.cwd ?? "",
        (request.argv ?? [])[0],
        (request.argv ?? [])[2],
        "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.",
    ] {
        guard rendered.contains(expected) else {
            fputs("self-test failed: rendered request missing \(expected)\n", stderr)
            return 1
        }
    }
    let promptReason = approvalPromptReason(for: request)
    let expectedPrompt = "Use Dummy API? Airlabs API test call (dummy self-test) (enables real vault for this request only)"
    guard promptReason == expectedPrompt else {
        fputs("self-test failed: Touch ID prompt reason = \(promptReason), want \(expectedPrompt)\n", stderr)
        return 1
    }
    guard promptReason.count <= 130 else {
        fputs("self-test failed: Touch ID prompt reason too long (\(promptReason.count) chars)\n", stderr)
        return 1
    }
    for forbidden in [request.agent, request.uuid, request.field, request.env ?? "", request.cwd ?? "", (request.argv ?? [])[0], (request.argv ?? [])[2]] {
        guard !promptReason.contains(forbidden) else {
            fputs("self-test failed: Touch ID prompt reason leaked detail \(forbidden)\n", stderr)
            return 1
        }
    }
    let longReasonRequest = ApprovalRequest(
        agent: request.agent, cwd: request.cwd, uuid: request.uuid, title: "Dummy API",
        field: request.field, env: request.env,
        reason: "A deliberately long purpose that keeps going and going so the system Touch ID prompt must be shortened without hiding the item name or the start of the purpose from the user in the short prompt",
        argv: request.argv, timeout_seconds: request.timeout_seconds, enables_real_vault: nil,
        kind: nil, site_origin: nil, action: nil,
        username_field: nil, password_field: nil, request_id: nil,
        submit: nil, fill_field: nil, target_field: nil
    )
    let longPrompt = approvalPromptReason(for: longReasonRequest)
    guard longPrompt.hasPrefix("Use Dummy API? A deliberately long purpose"), longPrompt.hasSuffix("…"), longPrompt.count <= 111 else {
        fputs("self-test failed: long Touch ID prompt reason not shortened clearly: \(longPrompt)\n", stderr)
        return 1
    }

    // The wide pre-Touch-ID window must contain the full readable context and
    // exactly the two choices; the Touch ID prompt itself stays short.
    let uiController = ApprovalWindowController()
    let previewContent = makeApprovalContentView(
        itemTitle: request.title,
        reason: request.reason,
        agent: request.agent,
        details: renderRequestDetails(request),
        notice: "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.",
        controller: uiController
    )
    let uiText = allVisibleText(in: previewContent).joined(separator: "\n")
    for expected in [
        request.title,
        request.reason,
        request.agent,
        request.env ?? "",
        request.cwd ?? "",
        (request.argv ?? [])[0],
        (request.argv ?? [])[2],
        "Approve with Touch ID",
        "Deny",
        "real Enpass vault adapter",
    ] {
        guard uiText.contains(expected) else {
            fputs("self-test failed: approval window missing \(expected)\n", stderr)
            return 1
        }
    }
    if let previewPath = argumentValue("--render-ui-out", in: args) {
        if let error = writePreviewPNG(
            itemTitle: request.title,
            reason: request.reason,
            agent: request.agent,
            details: renderRequestDetails(request),
            notice: "Approving also enables the real Enpass vault adapter for this one opted-in item/request only.",
            to: previewPath
        ) {
            fputs("self-test failed: could not render approval window PNG: \(error)\n", stderr)
            return 1
        }
    }
    // Verify validation fails closed when required fields are missing.
    let missingAgent = ApprovalRequest(
        agent: "", cwd: request.cwd, uuid: request.uuid, title: request.title,
        field: request.field, env: request.env, reason: request.reason,
        argv: request.argv, timeout_seconds: request.timeout_seconds,
        enables_real_vault: request.enables_real_vault,
        kind: nil, site_origin: nil, action: nil,
        username_field: nil, password_field: nil, request_id: nil,
        submit: nil, fill_field: nil, target_field: nil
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
            ),
            BatchExportItem(
                slug: "dummy-login-password",
                item_uuid: "dummy-login-uuid",
                title: "Dummy Login",
                field: "password",
                env: "",
                allowed_commands: [],
                timeout_seconds: 0,
                kind: "website_login",
                origin: "https://dummy.example",
                bundle: "avb"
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
        "ONE batch approval",
        "Dummy Login",
        "https://dummy.example",
        ".avb bundle dummy-login-password",
    ] {
        guard renderedBatch.contains(expected) else {
            fputs("self-test failed: batch render missing \(expected)\n", stderr)
            return 1
        }
    }
    let batchPrompt = batchApprovalPromptReason(for: dummyBatch)
    guard batchPrompt.hasPrefix("Export 2 items to Lightsail /home/ubuntu/.agent-vault/*.cms? Opt-in Enpass export"), batchPrompt.count <= 180 else {
        fputs("self-test failed: batch Touch ID prompt reason unexpected: \(batchPrompt)\n", stderr)
        return 1
    }
    if let batchOut = argumentValue("--batch-render-out", in: args) {
        do {
            try (renderedBatch + "\n").write(toFile: batchOut, atomically: true, encoding: .utf8)
        } catch {
            fputs("self-test failed: could not write batch render: \(error)\n", stderr)
            return 1
        }
    }
    if let batchPreviewPath = argumentValue("--batch-render-ui-out", in: args) {
        if let error = writePreviewPNG(
            itemTitle: "Export 1 vault item",
            reason: dummyBatch.reason,
            agent: dummyBatch.agent,
            details: renderedBatch,
            notice: nil,
            to: batchPreviewPath
        ) {
            fputs("self-test failed: could not render batch approval window PNG: \(error)\n", stderr)
            return 1
        }
    }
    let dummyLogin = ApprovalRequest(
        agent: "OpenCode",
        cwd: "", uuid: "dummy-login-uuid", title: "Dummy Website Login",
        field: "password", env: "", reason: "Sign in to dummy local test page",
        argv: [], timeout_seconds: 0, enables_real_vault: true,
        kind: "website_login", site_origin: "http://127.0.0.1:8080",
        action: "Fill username + password and submit the login on the active browser tab",
        username_field: "username", password_field: "password", request_id: "dummy-login-request",
        submit: true, fill_field: nil, target_field: nil
    )
    if let loginValidationError = validateRequest(dummyLogin) {
        fputs("self-test failed: dummy website-login request rejected: \(loginValidationError)\n", stderr)
        return 1
    }
    // Wire-format regression: website-login requests may carry null or missing
    // cwd/env/argv, while command requests must still reject them.
    let websiteLoginWireJSON = """
    {"agent":"OpenCode","cwd":null,"uuid":"dummy-login-uuid","title":"Dummy Website Login","field":"password","env":null,"reason":"Sign in to dummy local test page","argv":null,"timeout_seconds":0,"kind":"website_login","site_origin":"http://127.0.0.1:8080","action":"Fill username + password and submit the login on the active browser tab","username_field":"username","password_field":"password","request_id":"dummy-login-request","submit":true}
    """
    do {
        let decodedLogin = try JSONDecoder().decode(ApprovalRequest.self, from: Data(websiteLoginWireJSON.utf8))
        if let validationError = validateRequest(decodedLogin) {
            fputs("self-test failed: wire website-login JSON rejected: \(validationError)\n", stderr)
            return 1
        }
        let missingKeysJSON = """
        {"agent":"OpenCode","uuid":"dummy-login-uuid","title":"Dummy Website Login","field":"password","reason":"Sign in to dummy local test page","timeout_seconds":0,"kind":"website_login","site_origin":"http://127.0.0.1:8080","action":"Fill username + password and submit the login on the active browser tab","username_field":"username","password_field":"password","request_id":"dummy-login-request","submit":true}
        """
        let decodedMissing = try JSONDecoder().decode(ApprovalRequest.self, from: Data(missingKeysJSON.utf8))
        if let validationError = validateRequest(decodedMissing) {
            fputs("self-test failed: website-login JSON with missing cwd/env/argv rejected: \(validationError)\n", stderr)
            return 1
        }
        let commandMissingJSON = """
        {"agent":"Muse","cwd":null,"uuid":"u1","title":"Dummy API","field":"password","env":null,"reason":"test","argv":null,"timeout_seconds":120}
        """
        let decodedCommand = try JSONDecoder().decode(ApprovalRequest.self, from: Data(commandMissingJSON.utf8))
        if validateRequest(decodedCommand) == nil {
            fputs("self-test failed: command request with null cwd/env/argv was accepted\n", stderr)
            return 1
        }
    } catch {
        fputs("self-test failed: approval JSON decode regression: \(error)\n", stderr)
        return 1
    }
    let renderedLogin = renderRequestDetails(dummyLogin)
    for expected in [
        "SITE ORIGIN: http://127.0.0.1:8080",
        "Fill username + password and submit the login on the active browser tab",
        "USERNAME FIELD (metadata): username",
        "PASSWORD FIELD (metadata): password",
        "SUBMIT: YES",
        "will log in",
        "submits the login form",
        "never shown to the agent",
    ] {
        guard renderedLogin.contains(expected) else {
            fputs("self-test failed: website-login render missing \(expected)\n", stderr)
            return 1
        }
    }
    let fillOnlyLogin = ApprovalRequest(
        agent: "Muse", cwd: nil, uuid: "dummy-login-uuid", title: "Dummy Website Login",
        field: "password", env: nil, reason: "Fill only dummy test",
        argv: [], timeout_seconds: 0, enables_real_vault: nil,
        kind: "website_login", site_origin: "http://127.0.0.1:8080",
        action: "Fill password into the active browser tab (fill only; no submit)",
        username_field: "username", password_field: "password", request_id: "dummy-fill-only",
        submit: false, fill_field: "password", target_field: "password"
    )
    if validateRequest(fillOnlyLogin) != nil {
        fputs("self-test failed: fill-only login rejected\n", stderr)
        return 1
    }
    let renderedFillOnly = renderRequestDetails(fillOnlyLogin)
    guard renderedFillOnly.contains("SUBMIT: NO"), renderedFillOnly.contains("FIELD TO FILL: password (page field password)"), renderedFillOnly.contains("No auto-submit") else {
        fputs("self-test failed: fill-only render missing no-submit wording\n", stderr)
        return 1
    }
    guard let fillNotice = approvalNotice(for: fillOnlyLogin), fillNotice.contains("does not submit") else {
        fputs("self-test failed: fill-only notice missing no-submit wording\n", stderr)
        return 1
    }
    let otherAgent = ApprovalRequest(
        agent: "other-agent", cwd: "/tmp", uuid: "u1", title: "Dummy", field: "password",
        env: "DUMMY_KEY", reason: "test", argv: ["/usr/bin/true"], timeout_seconds: 30,
        enables_real_vault: nil, kind: nil, site_origin: nil, action: nil,
        username_field: nil, password_field: nil, request_id: nil,
        submit: nil, fill_field: nil, target_field: nil
    )
    if validateRequest(otherAgent) == nil {
        fputs("self-test failed: unauthorized agent accepted\n", stderr)
        return 1
    }
    let loginPrompt = approvalPromptReason(for: dummyLogin)
    guard loginPrompt == "Use Dummy Website Login on 127.0.0.1? Sign in to dummy local test page" else {
        fputs("self-test failed: website-login Touch ID reason = \(loginPrompt)\n", stderr)
        return 1
    }
    for forbidden in ["dummy-login-uuid", "dummy-login-request", "password_field", "USERNAME FIELD"] {
        guard !loginPrompt.contains(forbidden) else {
            fputs("self-test failed: website-login Touch ID prompt leaked detail \(forbidden)\n", stderr)
            return 1
        }
    }
    let loginContent = makeApprovalContentView(
        itemTitle: dummyLogin.title,
        reason: dummyLogin.reason,
        agent: dummyLogin.agent,
        details: renderedLogin,
        notice: approvalNotice(for: dummyLogin),
        controller: ApprovalWindowController(),
        siteOrigin: dummyLogin.site_origin
    )
    let loginUIText = allVisibleText(in: loginContent).joined(separator: "\n")
    for expected in [
        "Dummy Website Login",
        "SITE ORIGIN (exact match required)",
        "http://127.0.0.1:8080",
        "Sign in to dummy local test page",
        "Fill username + password and submit the login on the active browser tab",
        "WILL be submitted",
        "Approve with Touch ID",
        "Deny",
        "never shown to the agent",
    ] {
        guard loginUIText.contains(expected) else {
            fputs("self-test failed: website-login approval window missing \(expected)\n", stderr)
            return 1
        }
    }
    if let loginPreviewPath = argumentValue("--login-render-ui-out", in: args) {
        if let error = writePreviewPNG(
            itemTitle: dummyLogin.title,
            reason: dummyLogin.reason,
            agent: dummyLogin.agent,
            details: renderedLogin,
            notice: approvalNotice(for: dummyLogin),
            to: loginPreviewPath,
            siteOrigin: dummyLogin.site_origin
        ) {
            fputs("self-test failed: could not render website-login approval window PNG: \(error)\n", stderr)
            return 1
        }
    }
    print("self-test ok: wide pre-Touch-ID approval window, short Touch ID reason, biometric-only single prompt, website-login origin window, batch export rendering and SecAccessControl design")
    return 0
}

func allVisibleText(in view: NSView) -> [String] {
    var text: [String] = []
    if let field = view as? NSTextField {
        text.append(field.stringValue)
    }
    if let textView = view as? NSTextView {
        text.append(textView.string)
    }
    if let button = view as? NSButton {
        text.append(button.title)
    }
    for subview in view.subviews {
        text.append(contentsOf: allVisibleText(in: subview))
    }
    return text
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
    let choice = showApprovalWindow(
        itemTitle: request.title,
        reason: request.reason,
        agent: request.agent,
        details: renderRequestDetails(request),
        notice: approvalNotice(for: request),
        siteOrigin: request.kind == "website_login" ? request.site_origin : nil
    )
    guard choice == .approve else {
        writeResponse(ApprovalResponse(approved: false, reason: "Denied in the approval window before Touch ID."))
        return 0
    }
    // Exactly one Touch ID prompt after the explicit Approve click. Any failure
    // returns denied/unavailable; there is no password fallback and no retry.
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
    let count = request.items.count
    let noun = count == 1 ? "vault item" : "vault items"
    let choice = showApprovalWindow(
        itemTitle: "Export \(count) \(noun)",
        reason: request.reason,
        agent: request.agent,
        details: renderBatchExportRequest(request),
        notice: nil
    )
    guard choice == .approve else {
        writeResponse(ApprovalResponse(approved: false, reason: "Denied in the approval window before Touch ID."))
        return 0
    }
    // Exactly one Touch ID prompt for the whole batch after explicit Approve.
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
