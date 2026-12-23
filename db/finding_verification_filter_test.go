package db

import "testing"

func TestFindingFilterVerification(t *testing.T) {
	d := notifyTestDB(t)
	id, err := d.AddFinding(0, 0, "verification-filter", "", SeverityHigh, "s", "e", "w", nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, id) })
	count := func(verification string) int {
		t.Helper()
		_, n, err := d.ListFindingsPage(FindingFilter{VulnClass: "verification-filter", Verification: verification}, 1, 10)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("") != 1 || count(VerifyUnverified) != 1 || count(VerifyVerified) != 0 {
		t.Fatal("a new finding should be listed as unverified only")
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status=$1 WHERE id=$2`, VerifyVerified, id); err != nil {
		t.Fatal(err)
	}
	if count(VerifyVerified) != 1 || count(VerifyUnverified) != 0 {
		t.Fatal("the filter did not follow the verdict")
	}
}
