package agentvault

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Auditor appends hash-chained JSONL events. Callers must never include
// secrets or command output in events.
type Auditor struct {
	path string
	mu   sync.Mutex
}

func NewAuditor(path string) *Auditor {
	return &Auditor{path: path}
}

func (a *Auditor) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}

// Append writes one hash-chained event. The event hash is SHA-256 over the
// canonical JSON (encoding/json sorts map keys) of the event with prev and ts
// included, before adding hash.
func (a *Auditor) Append(event map[string]any) error {
	if a == nil || a.path == "" {
		return errors.New("audit log path is required")
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.lastHash()
	if err != nil {
		return err
	}

	record := make(map[string]any, len(event)+3)
	for k, v := range event {
		if k == "hash" || k == "prev" {
			continue
		}
		record[k] = v
	}
	record["ts"] = time.Now().Unix()
	record["prev"] = prev

	canonical, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	sum := sha256.Sum256(canonical)
	record["hash"] = hex.EncodeToString(sum[:])

	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}

	if dir := filepath.Dir(a.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create audit directory: %w", err)
		}
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("write audit log: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	return nil
}

func (a *Auditor) lastHash() (string, error) {
	const genesis = "GENESIS"
	data, err := os.ReadFile(a.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return genesis, nil
		}
		return "", fmt.Errorf("read audit log: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var last struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal([]byte(line), &last); err != nil {
			return "", fmt.Errorf("parse last audit record: %w", err)
		}
		if last.Hash == "" {
			return "", errors.New("last audit record has no hash")
		}
		return last.Hash, nil
	}
	return genesis, nil
}
