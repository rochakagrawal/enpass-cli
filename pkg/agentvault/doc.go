// Package agentvault implements the first, dummy-vault-only slice of the
// Enpass agent vault design.
//
// It provides an opt-in, default-deny policy, an approval interface, a dummy
// in-memory/file vault (fake values only), environment injection for an
// allowlisted command without a shell, secret masking, and a hash-chained
// audit log that never records secrets or command output.
//
// This package deliberately does not open a real Enpass vault, read
// MASTERPW/ENP_PIN, or integrate with Keychain. Production approval must come
// from a signed macOS broker with a native Touch ID sheet, which is not
// implemented in this slice.
package agentvault
