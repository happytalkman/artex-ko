package db

import "testing"

// TestValidVerificationStatus pins the finding_verifier adjudication whitelist:
// only the three ported Decepticon states are accepted, so RecordFindingVerification
// fails closed on anything else (triage-only statuses included).
func TestValidVerificationStatus(t *testing.T) {
	for _, s := range []string{VerifyUnverified, VerifyVerified, VerifyFalsePositive} {
		if !ValidVerificationStatus(s) {
			t.Errorf("ValidVerificationStatus(%q) = false, want true", s)
		}
	}
	// Triage statuses and junk are not verification states. Note false_positive is
	// shared by both axes and is intentionally valid above; confirmed/fixed are not.
	for _, s := range []string{"", "VERIFIED", FindingConfirmed, FindingFixed, FindingPending, "true", "ok"} {
		if ValidVerificationStatus(s) {
			t.Errorf("ValidVerificationStatus(%q) = true, want false", s)
		}
	}
}
