package sockettoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A relay signs its report tokens with an Ed25519 key of its own. The API
// holds each relay's public key under that relay's URL and checks a report
// token's subject against the key that signed it, so a relay, or anyone
// holding what a relay holds, can report only as itself.
//
// HS256 report tokens signed with the shared secret (IssueReportToken) are
// the format before this. ReportVerifier.LegacyHS256 accepts them for the
// release in which relays move to their own keys, and is left empty after,
// so the shared secret no longer authenticates any relay.

// ReportKey is a relay's report signing key.
type ReportKey ed25519.PrivateKey

// GenerateReportKey returns a new report key as ParseReportKey reads it.
func GenerateReportKey() (string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	return b64(seed), nil
}

// ParseReportKey reads a report key: the base64url Ed25519 seed (32 bytes).
// Empty is no key.
func ParseReportKey(s string) (ReportKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("report key is not a base64url Ed25519 seed (32 bytes)")
	}
	return ReportKey(ed25519.NewKeyFromSeed(seed)), nil
}

// Public is the key the API is configured with for this relay, as
// ParseRelayReportKeys reads it after the relay's URL.
func (k ReportKey) Public() PublicKey {
	pub := ed25519.PrivateKey(k).Public().(ed25519.PublicKey)
	return PublicKey{ID: KeyID(pub), Key: pub}
}

// String is the public key in configuration form (base64url).
func (p PublicKey) String() string { return b64(p.Key) }

// ReportSigner is what a relay signs its report tokens with: Key when it is
// set, else the shared secret (the legacy format).
type ReportSigner struct {
	Key         ReportKey
	LegacyHS256 Keys
}

// Ready reports whether the signer has a key to sign with.
func (s ReportSigner) Ready() bool { return len(s.Key) > 0 || len(s.LegacyHS256) > 0 }

// Issue signs the report token of the relay at relay (its public URL).
func (s ReportSigner) Issue(relay string, ttl time.Duration) (string, error) {
	if len(s.Key) == 0 {
		return IssueReportToken(s.LegacyHS256, relay, ttl)
	}
	if relay == "" {
		return "", errors.New("report token needs the relay's public URL")
	}
	t := newReportToken(jwt.SigningMethodEdDSA, relay, ttl)
	t.Header["kid"] = s.Key.Public().ID
	return t.SignedString(ed25519.PrivateKey(s.Key))
}

func newReportToken(m jwt.SigningMethod, relay string, ttl time.Duration) *jwt.Token {
	now := time.Now()
	return jwt.NewWithClaims(m, jwt.RegisteredClaims{
		Subject:   relay,
		Audience:  jwt.ClaimStrings{reportAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	})
}

// RelayReportKeys maps a relay's public URL (no trailing slash) to the
// public keys its report tokens may be signed with, newest first.
type RelayReportKeys map[string][]PublicKey

// relayKey is the form a relay URL is looked up by.
func relayKey(relay string) string { return strings.TrimRight(strings.TrimSpace(relay), "/") }

// ParseRelayReportKeys reads "url=key" pairs separated by commas, where key
// is a base64url Ed25519 public key (ReportKey.Public). A relay may appear
// more than once while its key rotates. Empty is no keys.
func ParseRelayReportKeys(s string) (RelayReportKeys, error) {
	out := RelayReportKeys{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		i := strings.LastIndexByte(pair, '=')
		if i <= 0 {
			return nil, fmt.Errorf("relay report key %q: want url=key", pair)
		}
		relay, x := relayKey(pair[:i]), strings.TrimSpace(pair[i+1:])
		pub, err := base64.RawURLEncoding.DecodeString(x)
		if relay == "" || err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("relay report key %q: want url=<base64url Ed25519 public key>", pair)
		}
		out[relay] = append(out[relay], PublicKey{ID: KeyID(pub), Key: pub})
	}
	return out, nil
}

// ReportVerifier checks report tokens at the API. Relays verifies EdDSA
// tokens: the token's subject must be a relay listed there and its kid one
// of that relay's keys. LegacyHS256, when set, also accepts HS256 tokens
// signed with the shared secret, whose subject any relay can choose.
type ReportVerifier struct {
	Relays      RelayReportKeys
	LegacyHS256 Keys
}

// Ready reports whether the verifier accepts any report token.
func (v ReportVerifier) Ready() bool { return len(v.Relays) > 0 || len(v.LegacyHS256) > 0 }

// Verify returns the public URL of the relay that signed raw.
func (v ReportVerifier) Verify(raw string) (relay string, err error) {
	methods := []string{jwt.SigningMethodEdDSA.Alg()}
	if len(v.LegacyHS256) > 0 {
		methods = append(methods, jwt.SigningMethodHS256.Alg())
	}
	return verifyReport(raw, methods, v.keyfunc)
}

func (v ReportVerifier) keyfunc(t *jwt.Token) (any, error) {
	switch t.Method.Alg() {
	case jwt.SigningMethodEdDSA.Alg():
		c, ok := t.Claims.(*jwt.RegisteredClaims)
		if !ok {
			return nil, errors.New("unexpected claims")
		}
		keys := v.Relays[relayKey(c.Subject)]
		if len(keys) == 0 {
			return nil, fmt.Errorf("no report key configured for relay %q", c.Subject)
		}
		kid, _ := t.Header["kid"].(string)
		for _, k := range keys {
			if k.ID == kid {
				return k.Key, nil
			}
		}
		return nil, fmt.Errorf("key %q is not a report key of relay %q", kid, c.Subject)
	case jwt.SigningMethodHS256.Alg():
		return v.LegacyHS256.verification(t)
	}
	return nil, fmt.Errorf("unexpected method %s", t.Method.Alg())
}
