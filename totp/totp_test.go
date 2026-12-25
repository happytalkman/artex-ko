package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// Test vectors from RFC 6238, appendix B.
func TestRFC6238(t *testing.T) {
	seed := "1234567890123456789012345678901234567890123456789012345678901234"
	for _, c := range []struct {
		alg  string
		size int
		at   int64
		want string
	}{
		{"SHA1", 20, 59, "94287082"}, {"SHA256", 32, 59, "46119246"}, {"SHA512", 64, 59, "90693936"},
		{"SHA1", 20, 1111111109, "07081804"}, {"SHA256", 32, 1111111109, "68084774"},
		{"SHA1", 20, 20000000000, "65353130"}, {"SHA512", 64, 20000000000, "47863826"},
	} {
		secret := base32.StdEncoding.EncodeToString([]byte(seed[:c.size]))
		k, err := Parse("otpauth://totp/x?digits=8&algorithm=" + c.alg + "&secret=" + strings.TrimRight(secret, "="))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := k.Code(time.Unix(c.at, 0)); got != c.want {
			t.Errorf("%s at %d = %s, want %s", c.alg, c.at, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	k, err := Parse(" gezd gnbv-gy3t qojq gezd gnbv gy3t qojq ")
	if err != nil {
		t.Fatal(err)
	}
	code, left := k.Code(time.Unix(59, 0))
	if code != "287082" || left != time.Second {
		t.Errorf("code %s left %s", code, left)
	}
	for _, bad := range []string{"", "not base32!", "otpauth://hotp/x?secret=GEZDGNBV", "otpauth://totp/x",
		"otpauth://totp/x?secret=GEZDGNBV&digits=99", "otpauth://totp/x?secret=GEZDGNBV&period=0", "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
