//go:build darwin && !cgo

package broker

// NewPlatformSignatureChecker fails closed when cgo is disabled because
// Security.framework SecCode verification is not linked.
func NewPlatformSignatureChecker() SignatureChecker {
	return UnsupportedSignatureChecker{}
}

// UnsupportedSignatureChecker rejects every caller.
type UnsupportedSignatureChecker struct{}

func (UnsupportedSignatureChecker) VerifyPID(int) (string, bool, error) {
	return "", false, ErrSignatureNotVerified
}
