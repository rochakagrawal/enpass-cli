//go:build !darwin

package broker

// NewPlatformSignatureChecker fails closed because real SecCode verification
// is only available on macOS.
func NewPlatformSignatureChecker() SignatureChecker {
	return UnsupportedSignatureChecker{}
}

// UnsupportedSignatureChecker rejects every caller.
type UnsupportedSignatureChecker struct{}

func (UnsupportedSignatureChecker) VerifyPID(int) (string, bool, error) {
	return "", false, ErrSignatureNotVerified
}
