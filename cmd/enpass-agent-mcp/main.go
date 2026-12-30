// Command enpass-agent-mcp is the stdio MCP shim for the agent vault. It
// exposes only list_opted_items, run_with_secret and request_website_login.
//
// Auto approval routing: the agent does not choose Mac Touch ID vs iPhone
// Face ID. If the Mac broker Unix socket is reachable, all calls go to the
// broker (Touch ID on Mac). If the broker is unavailable and a Lightsail
// Remote Vault sync directory is present (policy.json + *.manifest.json),
// list_opted_items reads metadata from the policy/manifest and
// request_website_login runs the sync runner + passkey relay, returning an
// approval_url for the agent to send Rochak (Face ID on iPhone). No vault key
// or secret is ever held by this shim.
//
// A local dummy backend is available only with the explicit
// -in-process-dummy flag for tests; it fails closed because native approval is
// not available in-process.
//
// MCP stdio handshake: initialize negotiates protocolVersion and returns
// tools capabilities + serverInfo, notifications/initialized gets no response,
// ping returns {}, tools/list advertises full inputSchemas, and tools/call
// returns MCP CallToolResult content/structuredContent/isError. Direct
// JSON-RPC tools/call callers that never initialize keep the legacy result
// fields (merged into the MCP result) and legacy JSON-RPC errors on failure.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

const defaultAuditPath = "/tmp/agent-vault-audit.jsonl"

// Backend is implemented by the auto-routed Mac-broker/Lightsail-sync backend
// and the in-process dummy test adapter. It deliberately has no
// get_secret/list-all-values method.
type Backend interface {
	ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error)
	RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error)
	RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (WebsiteLoginResult, error)
}

// WebsiteLoginResult is the metadata-only login result. Mac broker calls fill
// the embedded receipt; Lightsail sync fallback returns status pending_approval
// with the public approval_url for Rochak's iPhone Face ID approval.
type WebsiteLoginResult struct {
	agentvault.WebsiteLoginReceipt
	ApprovalURL string `json:"approval_url,omitempty"`
	Message     string `json:"message,omitempty"`
}

type localBackend struct {
	av *agentvault.AgentVault
}

func (b localBackend) ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.av.ListOptedItems(), nil
}

func (b localBackend) RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error) {
	return b.av.RunWithSecret(ctx, req)
}

func (b localBackend) RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (WebsiteLoginResult, error) {
	receipt, err := b.av.RequestWebsiteLogin(ctx, req, nil)
	if err != nil {
		return WebsiteLoginResult{}, err
	}
	return WebsiteLoginResult{WebsiteLoginReceipt: receipt}, nil
}

type brokerBackend struct {
	socketPath string
}

func (b brokerBackend) client() *broker.Client {
	return broker.NewClient(b.socketPath)
}

func (b brokerBackend) ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error) {
	return b.client().ListOptedItems(ctx)
}

func (b brokerBackend) RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error) {
	return b.client().RunWithSecret(ctx, req)
}

func (b brokerBackend) RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (WebsiteLoginResult, error) {
	receipt, err := b.client().RequestWebsiteLogin(ctx, req)
	if err != nil {
		return WebsiteLoginResult{}, err
	}
	return WebsiteLoginResult{WebsiteLoginReceipt: receipt}, nil
}

type mcpConfig struct {
	BrokerSocket      string
	SyncDir           string
	SyncRunner        string
	PasskeyRelayURL   string
	LoginBridgeSocket string
	ApprovalURLWait   time.Duration
}

type autoBackend struct {
	cfg mcpConfig
}

func unixSocketReachable(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func syncDirPresent(dir string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "policy.json"))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".manifest.json") {
			return true
		}
	}
	return false
}

// syncDirHasPolicy reports a Lightsail Remote Vault policy file exists (even
// with no manifests left, e.g. after the last item was revoked and its bundle
// deleted by the apply script; list_opted_items then correctly returns []).
func syncDirHasPolicy(dir string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "policy.json"))
	return err == nil && info.Mode().IsRegular()
}

func (b autoBackend) ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error) {
	if unixSocketReachable(b.cfg.BrokerSocket) {
		return brokerBackend{socketPath: b.cfg.BrokerSocket}.ListOptedItems(ctx)
	}
	if syncDirPresent(b.cfg.SyncDir) || syncDirHasPolicy(b.cfg.SyncDir) {
		return listSyncMetadata(b.cfg.SyncDir)
	}
	return nil, fmt.Errorf("Mac broker socket %s is not reachable and Remote Vault sync dir %s is incomplete (requires policy.json + *.manifest.json)", b.cfg.BrokerSocket, b.cfg.SyncDir)
}

func (b autoBackend) RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error) {
	if unixSocketReachable(b.cfg.BrokerSocket) {
		return brokerBackend{socketPath: b.cfg.BrokerSocket}.RunWithSecret(ctx, req)
	}
	if syncDirPresent(b.cfg.SyncDir) {
		return agentvault.RunResult{}, errors.New("run_with_secret requires the Mac broker (Touch ID); Remote Vault sync fallback supports list_opted_items and request_website_login with iPhone Face ID approval")
	}
	return agentvault.RunResult{}, fmt.Errorf("Mac broker socket %s is not reachable and Remote Vault sync dir %s is incomplete (requires policy.json + *.manifest.json)", b.cfg.BrokerSocket, b.cfg.SyncDir)
}

func (b autoBackend) RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (WebsiteLoginResult, error) {
	if unixSocketReachable(b.cfg.BrokerSocket) {
		return brokerBackend{socketPath: b.cfg.BrokerSocket}.RequestWebsiteLogin(ctx, req)
	}
	if syncDirPresent(b.cfg.SyncDir) {
		return runSyncWebsiteLogin(ctx, b.cfg, req)
	}
	return WebsiteLoginResult{}, fmt.Errorf("Mac broker socket %s is not reachable and Remote Vault sync dir %s is incomplete (requires policy.json + *.manifest.json)", b.cfg.BrokerSocket, b.cfg.SyncDir)
}

type remotePolicyDoc struct {
	Items []remotePolicyItem `json:"items"`
	// RevokedRemoteVaultItems carries Raycast's revocation tombstones from
	// the synced Mac policy: an untick that deleted the live item leaves its
	// UUID here, and any stale live entry for it must stay hidden.
	RevokedRemoteVaultItems []remoteRevokedTombstone `json:"revoked_remote_vault_items,omitempty"`
}

type remoteRevokedTombstone struct {
	UUID string `json:"uuid"`
}

func (d remotePolicyDoc) revokedUUIDs() map[string]bool {
	out := make(map[string]bool, len(d.RevokedRemoteVaultItems))
	for _, tombstone := range d.RevokedRemoteVaultItems {
		if uuid := strings.TrimSpace(tombstone.UUID); uuid != "" {
			out[uuid] = true
		}
	}
	return out
}

// syncAllowedNow reports whether the synced policy currently ticks this item
// for Remote Vault: explicit sync_allowed=true, mac_off_allowed=true, and not
// revoked (item flag or tombstone). Re-read on every call, so a policy sync
// (untick) removes the item from listing/use within the sync interval.
func syncAllowedNow(item remotePolicyItem, revoked map[string]bool) bool {
	if item.RemoteVaultRevoked || revoked[item.UUID] {
		return false
	}
	return item.SyncAllowed != nil && *item.SyncAllowed && item.MacOffAllowed
}

type remotePolicyItem struct {
	UUID                    string   `json:"uuid"`
	Title                   string   `json:"title"`
	Field                   string   `json:"field,omitempty"`
	Env                     string   `json:"env,omitempty"`
	Kind                    string   `json:"kind,omitempty"`
	RiskClass               string   `json:"risk_class"`
	MacOffAllowed           bool     `json:"mac_off_allowed"`
	MacAllowed              *bool    `json:"mac_allowed,omitempty"`
	SyncAllowed             *bool    `json:"sync_allowed,omitempty"`
	CommandExecutionAllowed *bool    `json:"command_execution_allowed,omitempty"`
	Origin                  string   `json:"origin,omitempty"`
	AllowedOrigins          []string `json:"allowed_origins,omitempty"`
	UsernameField           string   `json:"username_field,omitempty"`
	PasswordField           string   `json:"password_field,omitempty"`
	RemoteVaultRevoked      bool     `json:"remote_vault_revoked,omitempty"`
}

func loadRemotePolicyDoc(dir string) (remotePolicyDoc, error) {
	data, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return remotePolicyDoc{}, err
	}
	var doc remotePolicyDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return remotePolicyDoc{}, fmt.Errorf("parse Remote Vault policy metadata: %w", err)
	}
	return doc, nil
}

func loadSyncManifests(dir string) ([]syncbundle.Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var manifests []syncbundle.Manifest
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".manifest.json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var manifest syncbundle.Manifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("parse manifest %s: %w", entry.Name(), err)
		}
		manifests = append(manifests, manifest)
	}
	return manifests, nil
}

// loadSyncRevocations parses every *.revocations.json in dir (best effort for
// metadata listing: unparseable files are skipped; the sync runner remains
// the authoritative signed-revocation check before any decrypt). Files are
// named <bundle>.revocations.json; a list's entries may still scope by
// bundle_id/item_uuid/field inside the file.
func loadSyncRevocations(dir string) []*syncbundle.RevocationList {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var lists []*syncbundle.RevocationList
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".revocations.json") {
			continue
		}
		list, err := syncbundle.LoadRevocationFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		lists = append(lists, list)
	}
	return lists
}

func revokedForLists(lists []*syncbundle.RevocationList, bundleID, uuid string) bool {
	for _, list := range lists {
		// UUID-level check (any field): a field-scoped revocation still hides
		// the item from metadata listing; the runner enforces field scope.
		if list.IsRevokedUUID(bundleID, uuid) {
			return true
		}
	}
	return false
}

func listSyncMetadata(dir string) ([]agentvault.ItemSummary, error) {
	// Re-read the synced policy on every call: a Mac tick/untick synced by
	// scripts/sync-agent-policy-to-lightsail.sh (metadata only, ~30s poll)
	// shows up here with no MCP restart. An item lists only while the
	// current policy ticks it (sync_allowed + mac_off_allowed, not revoked)
	// AND a non-revoked bundle manifest still exposes it.
	doc, err := loadRemotePolicyDoc(dir)
	if err != nil {
		return nil, err
	}
	policyItems := doc.Items
	revoked := doc.revokedUUIDs()
	manifests, err := loadSyncManifests(dir)
	if err != nil {
		return nil, err
	}
	revocations := loadSyncRevocations(dir)
	// uuid -> bundle IDs that still expose it (not revoked for that bundle).
	availableBundles := make(map[string][]string)
	for _, manifest := range manifests {
		for _, item := range manifest.Items {
			if revokedForLists(revocations, manifest.BundleID, item.UUID) {
				continue
			}
			availableBundles[item.UUID] = append(availableBundles[item.UUID], manifest.BundleID)
		}
	}
	out := make([]agentvault.ItemSummary, 0, len(policyItems))
	for _, item := range policyItems {
		if !syncAllowedNow(item, revoked) || len(availableBundles[item.UUID]) == 0 {
			continue
		}
		kind := strings.TrimSpace(item.Kind)
		if kind == "" {
			kind = agentvault.PolicyKindAPIKey
		}
		if kind != agentvault.PolicyKindWebsiteLogin && kind != agentvault.PolicyKindAPIKey {
			continue
		}
		field := strings.TrimSpace(item.Field)
		if kind == agentvault.PolicyKindWebsiteLogin && field == "" {
			field = strings.TrimSpace(item.PasswordField)
		}
		summary := agentvault.ItemSummary{
			UUID:        item.UUID,
			Title:       item.Title,
			Field:       field,
			Env:         item.Env,
			Kind:        kind,
			SyncAllowed: true,
		}
		if kind == agentvault.PolicyKindWebsiteLogin {
			summary.AllowedOrigins = append([]string(nil), item.AllowedOrigins...)
			summary.UsernameField = item.UsernameField
		}
		out = append(out, summary)
	}
	return out, nil
}

func safeBundleID(id string) bool {
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, "/\\") {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func findSyncManifestForItem(dir, uuid string) (*syncbundle.Manifest, error) {
	// Current synced policy gate: an untick synced from the Mac
	// (sync_allowed=false / revoked / tombstone) blocks Lightsail use at the
	// MCP layer immediately, even before the signed-revocation apply script
	// deletes the bundle. The sync runner remains the authoritative check.
	if doc, err := loadRemotePolicyDoc(dir); err != nil {
		return nil, err
	} else {
		revoked := doc.revokedUUIDs()
		allowed := false
		for _, item := range doc.Items {
			if item.UUID == uuid && syncAllowedNow(item, revoked) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: item %s is not sync-allowed in the current Remote Vault policy (unticked on the Mac or never ticked)", syncbundle.ErrNotEligibleForOffline, uuid)
		}
	}
	manifests, err := loadSyncManifests(dir)
	if err != nil {
		return nil, err
	}
	revocations := loadSyncRevocations(dir)
	var best *syncbundle.Manifest
	for i := range manifests {
		manifest := &manifests[i]
		found := false
		for _, item := range manifest.Items {
			if item.UUID == uuid {
				found = true
				break
			}
		}
		if !found || revokedForLists(revocations, manifest.BundleID, uuid) {
			continue
		}
		if best == nil || manifest.CreatedAt > best.CreatedAt ||
			(manifest.CreatedAt == best.CreatedAt && manifest.ExpiresAt > best.ExpiresAt) {
			best = manifest
		}
	}
	if best == nil {
		return nil, fmt.Errorf("%w: item %s is not present in any Remote Vault bundle manifest", syncbundle.ErrNotEligibleForOffline, uuid)
	}
	if !safeBundleID(best.BundleID) {
		return nil, fmt.Errorf("%w: unsafe bundle id in manifest", syncbundle.ErrExportPolicyInvalid)
	}
	return best, nil
}

func expandHomePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" {
		home, _ := os.UserHomeDir()
		return home
	}
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return p
}

func setEnvValue(env []string, name, value string) []string {
	prefix := name + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func envValue(env []string, name string) string {
	prefix := name + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return kv[len(prefix):]
		}
	}
	return ""
}

func syncRunnerEnv() []string {
	env := setEnvValue(os.Environ(), syncbundle.EnableRealSyncEnv, "1")
	if strings.TrimSpace(envValue(env, "ENPASS_AGENT_CALLER_TOKEN")) != "" {
		return env
	}
	tokenFile := strings.TrimSpace(envValue(env, "ENPASS_AGENT_LOCAL_TOKEN_FILE"))
	if tokenFile == "" {
		tokenFile = filepath.Join(homeDir(), ".agent-vault-approve", "local-api-token")
	}
	data, err := os.ReadFile(expandHomePath(tokenFile))
	if err != nil {
		return env
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return env
	}
	// Passed only to the runner child process; never logged or returned.
	return setEnvValue(env, "ENPASS_AGENT_CALLER_TOKEN", token)
}

func homeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

type approvalURLFile struct {
	RequestID   string `json:"request_id"`
	ApprovalURL string `json:"approval_url"`
}

func readApprovalURLFile(path string) (approvalURLFile, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return approvalURLFile{}, false
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return approvalURLFile{}, false
	}
	var info approvalURLFile
	if json.Unmarshal(trimmed, &info) == nil && strings.TrimSpace(info.ApprovalURL) != "" {
		info.ApprovalURL = strings.TrimSpace(info.ApprovalURL)
		info.RequestID = strings.TrimSpace(info.RequestID)
		return info, true
	}
	plain := string(trimmed)
	if strings.HasPrefix(plain, "https://") || strings.HasPrefix(plain, "http://") {
		return approvalURLFile{ApprovalURL: plain}, true
	}
	return approvalURLFile{}, false
}

func sanitizeRunnerStderr(buf *bytes.Buffer) string {
	text := strings.TrimSpace(buf.String())
	if len(text) > 2048 {
		text = text[:2048] + "...[truncated]"
	}
	return text
}

func runSyncWebsiteLogin(ctx context.Context, cfg mcpConfig, req agentvault.WebsiteLoginRequest) (WebsiteLoginResult, error) {
	var result WebsiteLoginResult
	agent, err := agentvault.NormalizeAgent(req.Agent)
	if err != nil {
		return result, err
	}
	req.Agent = agent
	uuid := strings.TrimSpace(req.UUID)
	if uuid == "" || strings.TrimSpace(req.Reason) == "" {
		return result, errors.New("uuid and reason required")
	}
	origin, err := agentvault.NormalizeOrigin(req.Origin)
	if err != nil {
		return result, err
	}
	req.UUID = uuid
	req.Origin = origin
	syncDir := expandHomePath(cfg.SyncDir)
	runnerPath := expandHomePath(cfg.SyncRunner)
	manifest, err := findSyncManifestForItem(syncDir, uuid)
	if err != nil {
		return result, err
	}
	bundlePath := filepath.Join(syncDir, manifest.BundleID+".avb")
	revocationsPath := filepath.Join(syncDir, manifest.BundleID+".revocations.json")
	required := []string{
		runnerPath,
		filepath.Join(syncDir, "policy.json"),
		bundlePath,
		revocationsPath,
		filepath.Join(syncDir, "issuer-public-key.hex"),
		filepath.Join(syncDir, "recipient.x25519.hex"),
	}
	for _, path := range required {
		info, err := os.Stat(path)
		if err != nil {
			return result, fmt.Errorf("Remote Vault file unavailable: %s: %w", filepath.Base(path), err)
		}
		if info.IsDir() {
			return result, fmt.Errorf("Remote Vault path is a directory: %s", filepath.Base(path))
		}
	}
	if info, err := os.Stat(runnerPath); err == nil && info.Mode()&0o111 == 0 {
		return result, fmt.Errorf("sync runner is not executable: %s", runnerPath)
	}
	tmpDir, err := os.MkdirTemp("", "enpass-agent-mcp-approval-")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(tmpDir)
	urlFile := filepath.Join(tmpDir, "approval-url.json")
	args := []string{
		"-mode", "website-login",
		"-bundle", bundlePath,
		"-policy", filepath.Join(syncDir, "policy.json"),
		"-revocations", revocationsPath,
		"-revocation-state", filepath.Join(syncDir, "revocation-state.json"),
		"-issuer-public-key", filepath.Join(syncDir, "issuer-public-key.hex"),
		"-recipient-private-key", filepath.Join(syncDir, "recipient.x25519.hex"),
		"-passkey-relay-url", cfg.PasskeyRelayURL,
		"-login-bridge-socket", expandHomePath(cfg.LoginBridgeSocket),
		"-audit", filepath.Join(syncDir, "login-audit.jsonl"),
		"-approval-url-file", urlFile,
	}
	requestJSON, err := json.Marshal(req)
	if err != nil {
		return result, err
	}
	cmd := exec.Command(runnerPath, args...)
	cmd.Stdin = bytes.NewReader(append(requestJSON, '\n'))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = syncRunnerEnv()
	if err := cmd.Start(); err != nil {
		return result, fmt.Errorf("start sync runner: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	wait := cfg.ApprovalURLWait
	if wait <= 0 {
		wait = 15 * time.Second
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	pending := func(info approvalURLFile) WebsiteLoginResult {
		return WebsiteLoginResult{
			WebsiteLoginReceipt: agentvault.WebsiteLoginReceipt{
				OK:        false,
				Status:    "pending_approval",
				RequestID: info.RequestID,
				ItemUUID:  uuid,
				Origin:    origin,
				Field:     strings.TrimSpace(req.Field),
			},
			ApprovalURL: info.ApprovalURL,
			Message:     "Approval pending: send approval_url to Rochak for iPhone Face ID approval. The sync runner completes the website login after approval.",
		}
	}
	for {
		if info, ok := readApprovalURLFile(urlFile); ok {
			return pending(info), nil
		}
		select {
		case err := <-done:
			if info, ok := readApprovalURLFile(urlFile); ok {
				return pending(info), nil
			}
			if err != nil {
				return result, fmt.Errorf("sync runner failed: %w: %s", err, sanitizeRunnerStderr(&stderr))
			}
			return result, fmt.Errorf("sync runner exited without approval_url: %s", sanitizeRunnerStderr(&stderr))
		case <-ticker.C:
		case <-timer.C:
			_ = cmd.Process.Kill()
			<-done
			return result, fmt.Errorf("sync runner did not publish approval_url within %s", wait)
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			<-done
			return result, ctx.Err()
		}
	}
}

const (
	mcpLatestProtocolVersion = "2025-06-18"
	mcpServerName            = "enpass-agent-mcp"
	mcpFallbackVersion       = "1.0.0"
)

var mcpSupportedProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

func negotiateProtocolVersion(clientVersion string) string {
	for _, v := range mcpSupportedProtocolVersions {
		if clientVersion == v {
			return v
		}
	}
	return mcpLatestProtocolVersion
}

func serverVersion() string {
	return mcpFallbackVersion
}

type mcpServerState struct {
	sawInitialize   bool
	protocolVersion string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	HasID   bool            `json:"-"`
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type initializeResult struct {
	ProtocolVersion string     `json:"protocolVersion"`
	Capabilities    any        `json:"capabilities"`
	ServerInfo      serverInfo `json:"serverInfo"`
	Instructions    string     `json:"instructions,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func defaultBrokerSocket() string {
	if v := os.Getenv("ENPASS_AGENT_BROKER_SOCKET"); v != "" {
		return v
	}
	return "/tmp/enpass-agent-broker.sock"
}

func defaultSyncDir() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_SYNC_DIR")); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".agent-vault", "sync")
}

func defaultSyncRunner() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_SYNC_RUNNER")); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".local", "bin", "enpass-agent-sync-runner")
}

func defaultPasskeyRelayURL() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_PASSKEY_RELAY_URL")); v != "" {
		return v
	}
	return "http://127.0.0.1:8792"
}

func defaultLoginBridgeSocket() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_LOGIN_BRIDGE_SOCKET")); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".agent-vault", "login-bridge.sock")
}

func main() {
	brokerSocket := flag.String("broker-socket", defaultBrokerSocket(), "Mac broker Unix socket path (auto-routes to broker when reachable)")
	agentFlag := flag.String("agent", agentFromEnv(), "caller agent name: Muse or OpenCode (only these two may request credentials)")
	inProcessDummy := flag.Bool("in-process-dummy", false, "TEST/DUMMY ONLY: bypass broker with local dummy vault (fails closed on approval)")
	dummyVaultPath := flag.String("dummy-vault", "", "with -in-process-dummy: optional dummy vault JSON file")
	auditPath := flag.String("audit", defaultAuditPath, "with -in-process-dummy: audit JSONL path")
	syncDir := flag.String("sync-dir", defaultSyncDir(), "Lightsail Remote Vault sync directory (policy.json + *.manifest.json; env ENPASS_AGENT_SYNC_DIR)")
	syncRunner := flag.String("sync-runner", defaultSyncRunner(), "Lightsail enpass-agent-sync-runner path for Remote Vault website-login fallback (env ENPASS_AGENT_SYNC_RUNNER)")
	passkeyRelayURL := flag.String("passkey-relay-url", defaultPasskeyRelayURL(), "Lightsail localhost passkey approval relay URL (env ENPASS_AGENT_PASSKEY_RELAY_URL)")
	loginBridgeSocket := flag.String("login-bridge-socket", defaultLoginBridgeSocket(), "Lightsail local enpass-agent-bridge Unix socket (env ENPASS_AGENT_LOGIN_BRIDGE_SOCKET)")
	flag.Parse()

	if bad := agentvault.ForbiddenUnlockEnv(os.Environ()); len(bad) > 0 {
		log.Fatalf("enpass-agent-mcp: agent mode refuses MASTERPW/ENP_PIN* in environment: %v", bad)
	}
	agentName, err := agentvault.NormalizeAgent(*agentFlag)
	if err != nil {
		log.Fatalf("enpass-agent-mcp: invalid -agent %q: %v (only Muse and OpenCode are allowed)", *agentFlag, err)
	}

	var backend Backend
	if *inProcessDummy {
		var (
			vault *agentvault.DummyVault
			err   error
		)
		if *dummyVaultPath != "" {
			vault, err = agentvault.LoadDummyVaultFile(*dummyVaultPath)
		} else {
			vault, err = agentvault.NewDummyVault(agentvault.DefaultDummyEntries())
		}
		if err != nil {
			log.Fatalf("enpass-agent-mcp: dummy vault: %v", err)
		}
		av, err := agentvault.NewAgentVault(
			agentvault.DefaultDummyPolicy(),
			vault,
			agentvault.UnavailableApprover{},
			*auditPath,
		)
		if err != nil {
			log.Fatalf("enpass-agent-mcp: %v", err)
		}
		backend = localBackend{av: av}
	} else {
		backend = autoBackend{cfg: mcpConfig{
			BrokerSocket:      *brokerSocket,
			SyncDir:           *syncDir,
			SyncRunner:        *syncRunner,
			PasskeyRelayURL:   *passkeyRelayURL,
			LoginBridgeSocket: *loginBridgeSocket,
		}}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveMCP(ctx, os.Stdin, os.Stdout, backend, agentName); err != nil {
		log.Fatalf("enpass-agent-mcp: %v", err)
	}
}

func agentFromEnv() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_AGENT")); v != "" {
		return v
	}
	return agentvault.AgentOpenCode
}

func serveMCP(ctx context.Context, r io.Reader, w io.Writer, backend Backend, agent string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	encoder := json.NewEncoder(w)
	state := &mcpServerState{}
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := encoder.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); err != nil {
				return err
			}
			continue
		}
		var probe map[string]json.RawMessage
		_ = json.Unmarshal(line, &probe)
		_, req.HasID = probe["id"]
		// JSON-RPC notifications (no id) and MCP notifications/* never get a response.
		if !req.HasID || strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		if len(req.ID) == 0 {
			req.ID = json.RawMessage("null")
		}
		resp := handleRPC(ctx, backend, req, agent, state)
		if err := encoder.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleRPC(ctx context.Context, backend Backend, req rpcRequest, agent string, state *mcpServerState) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	if len(req.ID) == 0 {
		resp.ID = json.RawMessage("null")
	}
	switch req.Method {
	case "initialize":
		var params initializeParams
		if len(req.Params) > 0 && string(req.Params) != "null" {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				resp.Error = &rpcError{Code: -32602, Message: fmt.Sprintf("invalid params: %v", err)}
				return resp
			}
		}
		negotiated := negotiateProtocolVersion(params.ProtocolVersion)
		if state != nil {
			state.sawInitialize = true
			state.protocolVersion = negotiated
		}
		resp.Result = initializeResult{
			ProtocolVersion: negotiated,
			Capabilities: map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			ServerInfo: serverInfo{Name: mcpServerName, Version: serverVersion()},
			Instructions: "Agent vault: list_opted_items returns metadata only, never values. " +
				"request_website_login may return status pending_approval with approval_url for Rochak's iPhone Face ID approval. " +
				"Only Muse and OpenCode may request credentials.",
		}
		return resp
	case "ping":
		resp.Result = map[string]any{}
		return resp
	case "tools/list":
		resp.Result = map[string]any{"tools": mcpToolsList()}
		return resp
	case "tools/call":
		result, rpcErr := handleToolCall(ctx, backend, req, agent, state)
		if rpcErr != nil {
			resp.Error = rpcErr
			return resp
		}
		resp.Result = result
		return resp
	case "":
		resp.Error = &rpcError{Code: -32600, Message: "invalid request: missing method"}
		return resp
	default:
		resp.Error = &rpcError{Code: -32601, Message: fmt.Sprintf("unknown method: %s", req.Method)}
		return resp
	}
}

func mcpToolsList() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_opted_items",
			"description": "List items explicitly opted in to the agent vault (Mac broker when reachable, otherwise Remote Vault policy/manifest metadata). Returns metadata only, never values.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "run_with_secret",
			"description": "Ask the Mac broker to run an allowlisted command with an approved opted-in api_key secret injected into its environment. Only Muse and OpenCode may call this through the MCP entry point. Output is masked and audited.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"uuid":    map[string]any{"type": "string", "description": "UUID of an opted-in api_key item from list_opted_items."},
					"reason":  map[string]any{"type": "string", "description": "Why the secret is needed; shown to Rochak for approval."},
					"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Allowlisted command argv; first element is the executable."},
					"cwd":     map[string]any{"type": "string", "description": "Optional working directory for the command."},
					"timeout": map[string]any{"type": "integer", "minimum": 1, "description": "Optional timeout in seconds."},
				},
				"required": []string{"uuid", "reason", "argv"},
			},
		},
		{
			"name":        "request_website_login",
			"description": "Fill (and by default submit) an opted-in website login on an exact approved origin. Auto-routes: Mac broker Touch ID when reachable, otherwise Lightsail Remote Vault sync runner + passkey relay returning approval_url for Rochak's iPhone Face ID. Only Muse and OpenCode may call this through the MCP entry point. Returns metadata-only status; never a password or username.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"uuid":         map[string]any{"type": "string", "description": "UUID of an opted-in website_login item from list_opted_items."},
					"origin":       map[string]any{"type": "string", "description": "Exact approved origin, e.g. https://coleman.com.au (must match allowed_origins)."},
					"reason":       map[string]any{"type": "string", "description": "Why the login is needed; shown to Rochak for approval."},
					"submit":       map[string]any{"type": "boolean", "description": "Default true for full website_login; explicit false is fill-only. Page-field fill defaults false and submits only when explicitly true."},
					"field":        map[string]any{"type": "string", "description": "Optional single credential field (policy username_field or password_field) for page-field fill."},
					"target_field": map[string]any{"type": "string", "description": "Optional page input name/id for single page-field fill."},
				},
				"required": []string{"uuid", "origin", "reason"},
			},
		},
	}
}

func handleToolCall(ctx context.Context, backend Backend, req rpcRequest, agent string, state *mcpServerState) (any, *rpcError) {
	var params callParams
	if len(req.Params) == 0 {
		return nil, &rpcError{Code: -32602, Message: "invalid params: missing params"}
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("invalid params: %v", err)}
	}
	legacy, err := executeTool(ctx, backend, params, agent)
	if err != nil {
		// MCP clients (those that sent initialize) get a CallToolResult with
		// isError. Direct JSON-RPC callers that never initialized keep the
		// legacy JSON-RPC error.
		if state != nil && state.sawInitialize {
			return toolCallErrorResult(err), nil
		}
		return nil, &rpcError{Code: -32000, Message: err.Error()}
	}
	return toolCallSuccessResult(legacy), nil
}

func executeTool(ctx context.Context, backend Backend, params callParams, agent string) (any, error) {
	switch params.Name {
	case "list_opted_items":
		items, err := backend.ListOptedItems(ctx)
		if err != nil {
			return nil, err
		}
		if items == nil {
			items = []agentvault.ItemSummary{}
		}
		return map[string]any{"items": items}, nil
	case "run_with_secret":
		var args agentvault.RunRequest
		if len(params.Arguments) == 0 {
			return nil, fmt.Errorf("missing arguments")
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		args.Agent = agent
		result, err := backend.RunWithSecret(ctx, args)
		if err != nil {
			return nil, err
		}
		return result, nil
	case "request_website_login":
		var args agentvault.WebsiteLoginRequest
		if len(params.Arguments) == 0 {
			return nil, fmt.Errorf("missing arguments")
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		// The configured Muse/OpenCode agent name is supplied by this single
		// MCP entry point; broker still requires a verified signed caller.
		args.Agent = agent
		result, err := backend.RequestWebsiteLogin(ctx, args)
		if err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unknown tool: %s", params.Name)
	}
}

func toolCallSuccessResult(legacy any) any {
	raw, err := json.Marshal(legacy)
	if err != nil {
		raw = []byte(`{}`)
	}
	var asMap map[string]any
	merged := make(map[string]any)
	if err := json.Unmarshal(raw, &asMap); err == nil {
		for k, v := range asMap {
			merged[k] = v
		}
	}
	merged["content"] = []map[string]any{{"type": "text", "text": string(raw)}}
	merged["structuredContent"] = json.RawMessage(raw)
	merged["isError"] = false
	return merged
}

func toolCallErrorResult(err error) any {
	structured, _ := json.Marshal(map[string]any{"error": err.Error()})
	return map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(structured)}},
		"structuredContent": json.RawMessage(structured),
		"isError":           true,
	}
}
