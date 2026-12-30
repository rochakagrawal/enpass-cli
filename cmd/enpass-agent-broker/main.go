// Command enpass-agent-broker is the dummy-only phase-2 macOS broker skeleton.
// It listens on a user-only Unix socket and serves only list_opted_items and
// run_with_secret. The default vault is the in-memory/file dummy vault with
// fake dummy-* values; real Enpass access is disabled unless every gate in
// pkg/agentvault/enpassadapter passes.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
	"github.com/hazcod/enpass-cli/pkg/agentvault/enpassadapter"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

func allowedIdentitiesFromFlags(values []string) map[string]bool {
	allowed := make(map[string]bool, len(values))
	for _, identity := range values {
		identity = strings.TrimSpace(identity)
		if identity != "" {
			allowed[identity] = true
		}
	}
	return allowed
}

func defaultSocket() string {
	if v := os.Getenv("ENPASS_AGENT_BROKER_SOCKET"); v != "" {
		return v
	}
	return "/tmp/enpass-agent-broker.sock"
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	*s = append(*s, value)
	return nil
}

func main() {
	socketPath := flag.String("socket", defaultSocket(), "Unix-domain broker socket path")
	auditPath := flag.String("audit", "/tmp/agent-vault-audit.jsonl", "hash-chained audit JSONL path")
	dummyVaultPath := flag.String("dummy-vault", "", "optional JSON file of fake dummy vault entries (values must start dummy-)")
	policyPath := flag.String("policy", "", "optional policy JSON file (required with -real-vault); when set, the broker re-reads it on every request so Raycast tick/untick applies without a restart")
	approvalHelper := flag.String("approval-helper", "", "path to native approval helper (e.g. built from macos/AgentVaultApproval)")
	dummyApprove := flag.Bool("dummy-approve", false, "TEST/DUMMY ONLY: auto-approve requests; refuses to combine with -real-vault")
	tokenTTL := flag.Duration("token-ttl", 30*time.Second, "single-use approval token lifetime")
	allowUID := flag.Int("allow-uid", -1, "expected caller UID (required; default denies all)")
	allowPID := flag.Int("allow-pid", -1, "optional exact caller PID allowlist entry")
	dummyUnsigned := flag.Bool("dummy-allow-unsigned-caller", false, "TEST ONLY: skip code-signature verification for local dummy trials (default requires valid macOS SecCode signature + -allow-caller-identity)")
	var allowCallerIdentities stringListFlag
	flag.Var(&allowCallerIdentities, "allow-caller-identity", "repeatable: allowed verified codesign identity, e.g. codesign:<TEAMID>:<signing-identifier> (normal mode; empty denies all)")
	realVault := flag.Bool("real-vault", false, "enable gated real Enpass adapter (disabled unless ENPASS_AGENT_ENABLE_REAL_VAULT=1 + -policy + explicit approval)")
	vaultPath := flag.String("vault-path", "", "Enpass vault directory for -real-vault")
	vaultUnlock := flag.String("vault-unlock", "biometric", "real-vault unlock method: biometric (existing enpass-cli Touch ID/Keychain store) or prompt (/dev/tty master password)")
	localCallerLabel := flag.String("local-caller-label", "", "display label for -dummy-allow-unsigned-caller requests (e.g. OpenCode on Rochak's Mac); not a verified signature")
	loginBridgeSocket := flag.String("login-bridge-socket", "", "optional private Unix socket of signed enpass-agent-bridge; empty keeps website-login injection unavailable (fail closed)")
	flag.Parse()

	if bad := agentvault.ForbiddenUnlockEnv(os.Environ()); len(bad) > 0 {
		log.Fatalf("enpass-agent-broker: agent mode refuses MASTERPW/ENP_PIN* in environment: %s", strings.Join(bad, ", "))
	}
	if *approvalHelper != "" && *dummyApprove {
		log.Fatal("enpass-agent-broker: choose either -approval-helper or -dummy-approve, not both")
	}

	var innerApprover agentvault.Approver
	approvalMode := "unavailable (fail closed)"
	switch {
	case *approvalHelper != "":
		innerApprover = agentvault.HelperApprover{Path: *approvalHelper, Timeout: 3 * time.Minute}
		approvalMode = "native helper " + *approvalHelper
	case *dummyApprove:
		innerApprover = &agentvault.StubApprover{Approved: true}
		approvalMode = "DUMMY auto-approve"
		log.Printf("WARNING: -dummy-approve is enabled; this is a dummy-vault test approver, not Touch ID")
	default:
		innerApprover = agentvault.UnavailableApprover{}
	}

	tokenApprover := &broker.TokenApprover{
		Inner: innerApprover,
		Store: broker.NewTokenStore(),
		TTL:   *tokenTTL,
	}
	var itemApprover agentvault.Approver = tokenApprover
	sharedAuditor := agentvault.NewAuditor(*auditPath)

	var (
		policyItems []agentvault.PolicyItem
		err         error
	)
	if *policyPath != "" {
		// AllowEmpty: unticking every item in Raycast leaves {"items":[]},
		// which the broker must serve as an empty list, not a startup failure.
		policyItems, err = agentvault.LoadPolicyFileAllowEmpty(*policyPath)
	} else {
		policyItems = agentvault.DefaultDummyPolicy()
	}
	if err != nil {
		log.Fatalf("enpass-agent-broker: policy: %v", err)
	}

	var (
		vault        agentvault.Vault
		closer       func()
		vaultSummary string
	)
	if *realVault {
		if *policyPath == "" {
			log.Fatal("enpass-agent-broker: -real-vault requires an explicit -policy file")
		}
		if *vaultPath == "" {
			log.Fatal("enpass-agent-broker: -real-vault requires -vault-path")
		}
		if *dummyApprove {
			log.Fatal("enpass-agent-broker: -dummy-approve cannot be combined with -real-vault")
		}
		gateCfg := enpassadapter.Config{
			VaultPath:      *vaultPath,
			ExplicitOptIn:  true,
			ApprovalReason: "broker CLI flag -real-vault given by operator",
		}
		var gateErr error
		switch *vaultUnlock {
		case "biometric":
			session, sessionErr := enpassadapter.NewRealVaultSession(gateCfg, sharedAuditor)
			if sessionErr != nil {
				gateErr = sessionErr
				break
			}
			vault = session.Vault()
			closer = func() { _ = session.Close() }
			itemApprover = session.WrapApprover(tokenApprover)
			vaultSummary = "GATED real Enpass adapter via combined single-prompt Touch ID/Keychain unlock"
		case "prompt":
			var source *enpassadapter.RealVaultSource
			source, gateErr = enpassadapter.OpenGated(context.Background(), gateCfg, enpassadapter.GateDeps{
				Approver:    tokenApprover,
				Credentials: enpassadapter.PromptCredentialProvider{},
				Opener:      enpassadapter.OpenLegacyEnpass,
				Auditor:     sharedAuditor,
			})
			if gateErr == nil {
				vault = source
				closer = func() { _ = source.Close() }
				vaultSummary = "GATED real Enpass adapter via standalone tty master password prompt"
			}
		default:
			log.Fatalf("enpass-agent-broker: unknown -vault-unlock %q (use biometric or prompt)", *vaultUnlock)
		}
		if gateErr != nil {
			log.Fatalf("enpass-agent-broker: real vault gate: %v", gateErr)
		}
	} else {
		if *dummyVaultPath != "" {
			vault, err = agentvault.LoadDummyVaultFile(*dummyVaultPath)
		} else {
			vault, err = agentvault.NewDummyVault(agentvault.DefaultDummyEntries())
		}
		if err != nil {
			log.Fatalf("enpass-agent-broker: dummy vault: %v", err)
		}
		vaultSummary = "DUMMY in-memory/file fake vault"
	}
	if closer != nil {
		defer closer()
	}

	av, err := agentvault.NewAgentVaultWithAuditor(policyItems, vault, itemApprover, sharedAuditor)
	if err != nil {
		log.Fatalf("enpass-agent-broker: %v", err)
	}
	if *policyPath != "" {
		// Live reload: every list/run/website-login re-reads this file
		// (hash-compared), so Raycast tick/untick needs no broker restart.
		if err := av.BindPolicyFile(*policyPath); err != nil {
			log.Fatalf("enpass-agent-broker: bind policy file for live reload: %v", err)
		}
	}

	var verifier broker.Verifier
	switch {
	case *allowUID < 0:
		verifier = broker.DenyAllVerifier{}
	case *dummyUnsigned:
		v := &broker.PolicyVerifier{
			AllowedUIDs:      map[uint32]bool{uint32(*allowUID): true},
			RequireSignature: false,
			LocalCallerLabel: *localCallerLabel,
		}
		if *allowPID >= 0 {
			v.AllowedPIDs = map[int]bool{*allowPID: true}
		}
		verifier = v
		log.Printf("WARNING: -dummy-allow-unsigned-caller disables code-signature verification (unverified local UID allowlist; approval prompt still required)")
	default:
		if len(allowCallerIdentities) > 0 {
			if err := broker.ValidateCallerIdentityAllowlist(allowCallerIdentities); err != nil {
				log.Fatalf("enpass-agent-broker: invalid -allow-caller-identity allowlist: %v", err)
			}
		}
		allowedIdentities := allowedIdentitiesFromFlags(allowCallerIdentities)
		v := &broker.PolicyVerifier{
			AllowedUIDs:       map[uint32]bool{uint32(*allowUID): true},
			AllowedIdentities: allowedIdentities,
			RequireSignature:  true,
			Signatures:        broker.NewPlatformSignatureChecker(),
		}
		if *allowPID >= 0 {
			v.AllowedPIDs = map[int]bool{*allowPID: true}
		}
		verifier = v
		if len(allowedIdentities) == 0 {
			log.Printf("enpass-agent-broker: code-signature verification enabled but no -allow-caller-identity given; all callers will be denied")
		} else {
			log.Printf("enpass-agent-broker: code-signature verification enabled; allowed identities=%v", []string(allowCallerIdentities))
		}
	}

	var loginInjector agentvault.WebsiteLoginInjector
	if *loginBridgeSocket != "" {
		loginInjector = weblogin.NewUnixInjectorClient(*loginBridgeSocket, 30*time.Second)
	}
	server, err := broker.NewServer(broker.ServerConfig{
		SocketPath:           *socketPath,
		AgentVault:           av,
		Verifier:             verifier,
		WebsiteLoginInjector: loginInjector,
	})
	if err != nil {
		log.Fatalf("enpass-agent-broker: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	policyLog := "fixed (no -policy file)"
	if *policyPath != "" {
		policyLog = "live-reload " + *policyPath
	}
	log.Printf("enpass-agent-broker: socket=%s vault=%s approval=%s audit=%s policy=%s", *socketPath, vaultSummary, approvalMode, *auditPath, policyLog)
	if err := server.Serve(ctx); err != nil {
		log.Fatalf("enpass-agent-broker: %v", err)
	}
}
