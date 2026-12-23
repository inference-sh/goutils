// Package enginetoken is what an engine and the API agree on for the
// engine's own credential: the token the engine signs for every call, and
// the names and fingerprints both sides compute from its keys.
//
// An engine enrolls an Ed25519 key once and keeps its private half on its
// host. Every call it makes carries a JWT it signed (RFC 7523 shape): header
// alg EdDSA, kid engine:<id>; claims iss = sub = engine:<id>, aud the API's
// origin, iat, and exp at most MaxTTL after iat. The API verifies it against
// the key pinned on the engine with no leeway: an expired token, one issued
// in the future and one that lives longer than MaxTTL are refused alike, and
// the engine corrects its clock from the refusal's Date header.
//
// Signer (the engine) and verifier (the API) are separate programs, so the
// format lives here, where both import its one definition. It is
// nodetoken's format with the engine: prefix; a remote's (remotetoken) is
// the same with remote:.
package enginetoken

import (
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/inference-sh/goutils/nodetoken"
)

const (
	// SubjectPrefix opens an engine token's kid, iss and sub (Subject).
	SubjectPrefix = "engine:"
	// MaxTTL caps how long after it was issued a token is good for.
	MaxTTL = nodetoken.MaxTTL
	// KeyFingerprintHeader carries, on an engine's socket upgrade, the
	// Fingerprint of the encryption key the engine registered with: the API
	// admits the socket for that key only.
	KeyFingerprintHeader = "X-Engine-Key-Fingerprint"
)

// ErrInvalid wraps every refusal of a token.
var ErrInvalid = errors.New("invalid engine token")

// Kind is the engine's nodetoken kind: what a verifier or signer for
// engines is made with.
var Kind = nodetoken.Kind{Name: "engine", Prefix: SubjectPrefix, ErrInvalid: ErrInvalid}

// Subject is engine id's kid, iss and sub.
func Subject(engineID string) string { return Kind.Subject(engineID) }

// EngineOfSubject is the engine a Subject names.
func EngineOfSubject(subject string) (string, bool) { return Kind.OfSubject(subject) }

// Fingerprint is a short fingerprint of an engine key as it travels (a
// signing key's EncodePublicKey, an encryption key's PEM): the first eight
// bytes of its SHA-256, hex. "" for no key.
func Fingerprint(key string) string { return nodetoken.Fingerprint(key) }

// Origin is rawURL's scheme and host, lower case: the audience a token for
// the API at rawURL names. "" when rawURL is not an absolute URL.
func Origin(rawURL string) string { return nodetoken.Origin(rawURL) }

// EncodePublicKey is a signing key's public half as it is enrolled and
// pinned: base64url, no padding.
func EncodePublicKey(key ed25519.PublicKey) string { return nodetoken.EncodePublicKey(key) }

// ParsePublicKey reads an EncodePublicKey.
func ParsePublicKey(s string) (ed25519.PublicKey, error) { return nodetoken.ParsePublicKey(s) }

// Sign is engineID's token for the API at audience (an Origin), issued at
// issuedAt and good for MaxTTL.
func Sign(key ed25519.PrivateKey, engineID, audience string, issuedAt time.Time) (string, error) {
	return Kind.Sign(key, engineID, audience, issuedAt)
}

// Kid is the engine a token's header names (kid engine:<id>), read without
// verifying anything: what the API looks the pinned key up by. ok is false
// for anything that is not a JWT naming an engine.
func Kid(token string) (engineID string, ok bool) { return Kind.Kid(token) }

// Verify checks that token is engineID's, signed by key, for one of
// audiences, and good at now: EdDSA only, iss and sub engineID's Subject,
// iat and exp present, exp at most MaxTTL after iat, no leeway. Every
// refusal is ErrInvalid.
func Verify(token string, key ed25519.PublicKey, engineID string, audiences []string, now time.Time) error {
	return Kind.Verify(token, key, engineID, audiences, now)
}
