// Package totp computes time-based one-time passwords (RFC 6238), so an agent
// can sign in to an account that has two-factor authentication without ever
// seeing the enrolment secret.
package totp

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 default algorithm
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrSecret reports an enrolment value that is neither a base32 secret nor an
// otpauth://totp URI. It never contains the value itself.
var ErrSecret = errors.New("invalid TOTP secret")

// Key is a parsed enrolment.
type Key struct {
	secret []byte
	digits int
	period int64
	hash   func() hash.Hash
}

// Parse accepts what sites show when enrolling an authenticator: a base32
// secret (spaces, dashes and lower case allowed) or an otpauth://totp URI.
func Parse(v string) (*Key, error) {
	v = strings.TrimSpace(v)
	k := &Key{digits: 6, period: 30, hash: sha1.New}
	if strings.HasPrefix(strings.ToLower(v), "otpauth://") {
		u, err := url.Parse(v)
		if err != nil || !strings.EqualFold(u.Host, "totp") {
			return nil, ErrSecret
		}
		q := u.Query()
		v = q.Get("secret")
		if d := q.Get("digits"); d != "" {
			if k.digits, err = strconv.Atoi(d); err != nil || k.digits < 6 || k.digits > 8 {
				return nil, ErrSecret
			}
		}
		if p := q.Get("period"); p != "" {
			if k.period, err = strconv.ParseInt(p, 10, 64); err != nil || k.period < 1 || k.period > 3600 {
				return nil, ErrSecret
			}
		}
		switch strings.ToUpper(q.Get("algorithm")) {
		case "", "SHA1":
		case "SHA256":
			k.hash = sha256.New
		case "SHA512":
			k.hash = sha512.New
		default:
			return nil, ErrSecret
		}
	}
	v = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(v))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(v)
	if err != nil || len(secret) == 0 {
		return nil, ErrSecret
	}
	k.secret = secret
	return k, nil
}

// Code returns the password valid at t and how long it stays valid.
func (k *Key) Code(t time.Time) (code string, left time.Duration) {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/k.period)) // #nosec G115 -- clock is after 1970
	mac := hmac.New(k.hash, k.secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:]) & 0x7fffffff
	mod := uint32(1)
	for range k.digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", k.digits, n%mod), time.Duration(k.period-t.Unix()%k.period) * time.Second
}
