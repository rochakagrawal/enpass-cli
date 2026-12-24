package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

var (
	ErrTokenInvalid  = errors.New("approval token invalid")
	ErrTokenUsed     = errors.New("approval token already used")
	ErrTokenExpired  = errors.New("approval token expired")
	ErrTokenMismatch = errors.New("approval token request hash mismatch")
)

// HashApprovalRequest binds approval to the complete request context:
// agent, cwd, item/field/env, reason, exact argv order, and timeout.
func HashApprovalRequest(req agentvault.ApprovalRequest) string {
	data, _ := json.Marshal(req)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type tokenRecord struct {
	binding   string
	expiresAt time.Time
	used      bool
}

// TokenStore issues short-lived single-use approval tokens bound to a request
// hash. Consume marks a token used only when binding and expiry both match.
type TokenStore struct {
	mu     sync.Mutex
	tokens map[string]tokenRecord
	now    func() time.Time
}

func NewTokenStore() *TokenStore {
	return &TokenStore{tokens: make(map[string]tokenRecord), now: time.Now}
}

func (s *TokenStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		fn = time.Now
	}
	s.now = fn
}

func (s *TokenStore) Issue(binding string, ttl time.Duration) (string, error) {
	if binding == "" {
		return "", fmt.Errorf("%w: empty binding", ErrTokenMismatch)
	}
	if ttl <= 0 {
		return "", errors.New("approval token ttl must be positive")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.tokens[id] = tokenRecord{binding: binding, expiresAt: s.now().Add(ttl)}
	return id, nil
}

func (s *TokenStore) Consume(id, binding string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[id]
	if !ok {
		return ErrTokenInvalid
	}
	if rec.used {
		return ErrTokenUsed
	}
	if !s.now().Before(rec.expiresAt) {
		delete(s.tokens, id)
		return ErrTokenExpired
	}
	if binding == "" || rec.binding != binding {
		return ErrTokenMismatch
	}
	rec.used = true
	s.tokens[id] = rec
	return nil
}

func (s *TokenStore) pruneLocked() {
	now := s.now()
	for id, rec := range s.tokens {
		if !now.Before(rec.expiresAt) {
			delete(s.tokens, id)
		}
	}
}

// TokenApprover wraps an approver, issues a single-use token bound to the
// approval request after a positive decision, and consumes it immediately
// before the executor may fetch the secret and run the command.
type TokenApprover struct {
	Inner agentvault.Approver
	Store *TokenStore
	TTL   time.Duration
}

func (a *TokenApprover) Approve(ctx context.Context, req agentvault.ApprovalRequest) (bool, error) {
	decision, err := a.ApproveDetailed(ctx, req)
	return decision.Approved, err
}

func (a *TokenApprover) ApproveDetailed(ctx context.Context, req agentvault.ApprovalRequest) (agentvault.ApprovalDecision, error) {
	var decision agentvault.ApprovalDecision
	if a.Inner == nil {
		return decision, agentvault.ErrApprovalUnavailable
	}
	decision, err := agentvault.ApproveWithDecision(ctx, a.Inner, req)
	if err != nil || !decision.Approved {
		return decision, err
	}
	store := a.Store
	if store == nil {
		store = NewTokenStore()
	}
	ttl := a.TTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	binding := HashApprovalRequest(req)
	token, err := store.Issue(binding, ttl)
	if err != nil {
		decision.Approved = false
		return decision, err
	}
	if err := store.Consume(token, binding); err != nil {
		decision.Approved = false
		return decision, err
	}
	return decision, nil
}
