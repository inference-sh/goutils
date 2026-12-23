// Package nodetoken is the self-signed credential of a machine the API
// tracks (an engine, a remote): the token the machine signs for every call
// with a key whose private half never leaves it, and the names and
// fingerprints both sides compute from its keys.
//
// A machine enrolls an Ed25519 key once and keeps its private half on its
// host. Every call it makes carries a JWT it signed (RFC 7523 shape): header
// alg EdDSA, kid <kind>:<id>; claims iss = sub = <kind>:<id>, aud the API's
// origin, iat, and exp at most MaxTTL after iat. The API verifies it against
// the key pinned on the machine's row with no leeway: an expired token, one
// issued in the future and one that lives longer than MaxTTL are refused
// alike.
//
// A Kind fixes the subject prefix, so an engine's token never reads as a
// remote's and the other way round. enginetoken and remotetoken are the two
// kinds; signer and verifier import the same one.
package nodetoken

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MaxTTL caps how long after it was issued a token is good for.
const MaxTTL = 5 * time.Minute

// Kind is one kind of machine's token: Name is what refusals call it
// ("engine"), Prefix opens its kid, iss and sub ("engine:"), and every
// refusal of its tokens wraps ErrInvalid.
type Kind struct {
	Name       string
	Prefix     string
	ErrInvalid error
}

// Subject is id's kid, iss and sub.
func (k Kind) Subject(id string) string { return k.Prefix + id }

// OfSubject is the machine a Subject of this kind names.
func (k Kind) OfSubject(subject string) (string, bool) {
	id, ok := strings.CutPrefix(subject, k.Prefix)
	return id, ok && id != ""
}

// Sign is id's token for the API at audience (an Origin), issued at
// issuedAt and good for MaxTTL.
func (k Kind) Sign(key ed25519.PrivateKey, id, audience string, issuedAt time.Time) (string, error) {
	if id == "" || audience == "" {
		return "", fmt.Errorf("%s token: it names its %s and its API", k.Name, k.Name)
	}
	subject := k.Subject(id)
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer:    subject,
		Subject:   subject,
		Audience:  jwt.ClaimStrings{audience},
		IssuedAt:  jwt.NewNumericDate(issuedAt),
		ExpiresAt: jwt.NewNumericDate(issuedAt.Add(MaxTTL)),
	})
	t.Header["kid"] = subject
	return t.SignedString(key)
}

// Kid is the machine a token's header names (kid <kind>:<id>), read without
// verifying anything: what the API looks the pinned key up by. ok is false
// for anything that is not a JWT naming a machine of this kind.
func (k Kind) Kid(token string) (id string, ok bool) {
	t, _, err := jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	if err != nil {
		return "", false
	}
	kid, _ := t.Header["kid"].(string)
	return k.OfSubject(kid)
}

// Verify checks that token is id's, signed by key, for one of audiences,
// and good at now: EdDSA only, iss and sub id's Subject, iat and exp
// present, exp at most MaxTTL after iat, no leeway. Every refusal wraps
// k.ErrInvalid.
func (k Kind) Verify(token string, key ed25519.PublicKey, id string, audiences []string, now time.Time) error {
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %s %s has no usable key", k.ErrInvalid, k.Name, id)
	}
	if len(audiences) == 0 {
		return fmt.Errorf("%w: no audience to check", k.ErrInvalid)
	}
	subject := k.Subject(id)
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithIssuer(subject),
		jwt.WithSubject(subject),
		jwt.WithAudience(audiences...),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	var c jwt.RegisteredClaims
	if _, err := parser.ParseWithClaims(token, &c, func(*jwt.Token) (any, error) { return key, nil }); err != nil {
		return fmt.Errorf("%w: %s %s: %v", k.ErrInvalid, k.Name, id, err)
	}
	if c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > MaxTTL {
		return fmt.Errorf("%w: %s %s: a token lives at most %s", k.ErrInvalid, k.Name, id, MaxTTL)
	}
	return nil
}

// Fingerprint is a short fingerprint of a key as it travels (a signing
// key's EncodePublicKey, an encryption key's PEM): the first eight bytes of
// its SHA-256, hex. Enough to tell one key from the next, and all of it a
// log line or a header carries. "" for no key.
func Fingerprint(key string) string {
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// Origin is rawURL's scheme and host, lower case: the audience a token for
// the API at rawURL names. "" when rawURL is not an absolute URL.
func Origin(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// EncodePublicKey is a signing key's public half as it is enrolled and
// pinned: base64url, no padding.
func EncodePublicKey(key ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(key)
}

// ParsePublicKey reads an EncodePublicKey.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key, base64url without padding")
	}
	return ed25519.PublicKey(b), nil
}
