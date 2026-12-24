//go:build darwin && cgo

package broker

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecCode.h>
#include <Security/SecRequirement.h>
#include <Security/SecStaticCode.h>
#include <Security/SecBase.h>
#include <stdio.h>
#include <stdlib.h>

static int av_copy_cfstring(CFStringRef s, char *buf, size_t cap) {
	if (s == NULL || buf == NULL || cap == 0) {
		return 0;
	}
	buf[0] = '\0';
	return CFStringGetCString(s, buf, (CFIndex)cap, kCFStringEncodingUTF8) ? 1 : 0;
}

static void av_set_error_stage(char *errorOut, size_t errorCap, const char *stage, OSStatus status) {
	if (errorOut == NULL || errorCap == 0) {
		return;
	}
	char detail[384];
	detail[0] = '\0';
	CFStringRef message = SecCopyErrorMessageString(status, NULL);
	if (message != NULL) {
		av_copy_cfstring(message, detail, sizeof(detail));
		CFRelease(message);
	}
	if (detail[0] == '\0') {
		snprintf(detail, sizeof(detail), "OSStatus %d", (int)status);
	}
	snprintf(errorOut, errorCap, "%s: %s", stage, detail);
}

// av_verify_pid_code looks up the live process by PID, validates its code
// signature against the compiled requirement, and returns its signing
// identifier and team identifier. It fails closed on any error.
static OSStatus av_verify_pid_code(
	int pid,
	const char *requirementCStr,
	char *identifierOut,
	size_t identifierCap,
	char *teamOut,
	size_t teamCap,
	char *errorOut,
	size_t errorCap
) {
	OSStatus status = errSecSuccess;
	CFStringRef reqString = NULL;
	SecRequirementRef requirement = NULL;
	CFNumberRef pidNumber = NULL;
	CFMutableDictionaryRef attributes = NULL;
	SecCodeRef code = NULL;
	SecStaticCodeRef staticCode = NULL;
	CFDictionaryRef info = NULL;

	if (identifierOut != NULL && identifierCap > 0) identifierOut[0] = '\0';
	if (teamOut != NULL && teamCap > 0) teamOut[0] = '\0';
	if (errorOut != NULL && errorCap > 0) errorOut[0] = '\0';

	if (pid <= 0 || requirementCStr == NULL) {
		status = errSecParam;
		av_set_error_stage(errorOut, errorCap, "parameters", status);
		goto done;
	}

	reqString = CFStringCreateWithCString(kCFAllocatorDefault, requirementCStr, kCFStringEncodingUTF8);
	if (reqString == NULL) {
		status = errSecParam;
		snprintf(errorOut, errorCap, "invalid code requirement string");
		goto done;
	}
	status = SecRequirementCreateWithString(reqString, kSecCSDefaultFlags, &requirement);
	CFRelease(reqString);
	reqString = NULL;
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecRequirementCreateWithString", status);
		goto done;
	}

	int pidValue = pid;
	pidNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &pidValue);
	if (pidNumber == NULL) {
		status = errSecAllocate;
		av_set_error_stage(errorOut, errorCap, "CFNumberCreate", status);
		goto done;
	}
	attributes = CFDictionaryCreateMutable(kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (attributes == NULL) {
		status = errSecAllocate;
		av_set_error_stage(errorOut, errorCap, "CFDictionaryCreateMutable", status);
		goto done;
	}
	CFDictionaryAddValue(attributes, kSecGuestAttributePid, pidNumber);

	status = SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code);
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecCodeCopyGuestWithAttributes", status);
		goto done;
	}

	// Dynamic validity of the live process (default flags are required here).
	status = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecCodeCheckValidity", status);
		goto done;
	}
	// Strict static validation of the code on disk, including all
	// architectures and nested code.
	status = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode);
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecCodeCopyStaticCode", status);
		goto done;
	}
	SecCSFlags staticFlags = kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode;
	status = SecStaticCodeCheckValidity(staticCode, staticFlags, requirement);
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecStaticCodeCheckValidity", status);
		goto done;
	}

	status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
	if (status != errSecSuccess) {
		av_set_error_stage(errorOut, errorCap, "SecCodeCopySigningInformation", status);
		goto done;
	}

	CFStringRef identifier = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
	if (!av_copy_cfstring(identifier, identifierOut, identifierCap)) {
		status = errSecMissingEntitlement;
		snprintf(errorOut, errorCap, "signed caller has no signing identifier");
		goto done;
	}
	CFStringRef team = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
	if (team != NULL) {
		if (!av_copy_cfstring(team, teamOut, teamCap)) {
			status = errSecParam;
			snprintf(errorOut, errorCap, "could not read caller team identifier");
			goto done;
		}
	}

done:
	if (info != NULL) CFRelease(info);
	if (staticCode != NULL) CFRelease(staticCode);
	if (code != NULL) CFRelease(code);
	if (attributes != NULL) CFRelease(attributes);
	if (pidNumber != NULL) CFRelease(pidNumber);
	if (requirement != NULL) CFRelease(requirement);
	return status;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

// DefaultCallerRequirement requires a valid code signature anchored to Apple
// and issued as a Developer ID certificate. Combined with PolicyVerifier's
// explicit AllowedIdentities allowlist, callers are pinned to a signed team +
// signing identifier.
const DefaultCallerRequirement = `anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`

// SecCodeSignatureChecker verifies a live process's code signature using
// macOS Security.framework (SecCodeCopyGuestWithAttributes +
// SecCodeCheckValidity + SecCodeCopySigningInformation). Any lookup, parse,
// signature or identity failure is an error and fails closed.
type SecCodeSignatureChecker struct {
	// Requirement overrides DefaultCallerRequirement when non-empty. Leave
	// empty for normal use; tests use it to exercise ad-hoc signed helpers.
	Requirement string
}

// NewPlatformSignatureChecker returns the real macOS SecCode checker.
func NewPlatformSignatureChecker() SignatureChecker {
	return SecCodeSignatureChecker{}
}

func cBufferString(buf []byte) string {
	if len(buf) == 0 {
		return ""
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
}

func (c SecCodeSignatureChecker) VerifyPID(pid int) (string, bool, error) {
	if pid <= 0 {
		return "", false, fmt.Errorf("invalid caller pid %d", pid)
	}
	requirement := strings.TrimSpace(c.Requirement)
	if requirement == "" {
		requirement = DefaultCallerRequirement
	}
	cRequirement := C.CString(requirement)
	defer C.free(unsafe.Pointer(cRequirement))

	identifierBuf := make([]byte, 512)
	teamBuf := make([]byte, 256)
	errorBuf := make([]byte, 512)
	status := C.av_verify_pid_code(
		C.int(pid),
		cRequirement,
		(*C.char)(unsafe.Pointer(&identifierBuf[0])),
		C.size_t(len(identifierBuf)),
		(*C.char)(unsafe.Pointer(&teamBuf[0])),
		C.size_t(len(teamBuf)),
		(*C.char)(unsafe.Pointer(&errorBuf[0])),
		C.size_t(len(errorBuf)),
	)
	if status != 0 {
		message := cBufferString(errorBuf)
		if message == "" {
			message = fmt.Sprintf("OSStatus %d", int(status))
		}
		return "", false, fmt.Errorf("SecCode verification failed for pid %d: %s", pid, message)
	}
	identifier := cBufferString(identifierBuf)
	if identifier == "" {
		return "", false, errors.New("SecCode signing information missing identifier")
	}
	team := cBufferString(teamBuf)
	if team != "" {
		return "codesign:" + team + ":" + identifier, true, nil
	}
	return "codesign:" + identifier, true, nil
}
