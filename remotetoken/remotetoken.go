// Package remotetoken is what a remote's daemon (belt remote start) and the
// API agree on for the remote's own credential: the token the daemon signs
// for every call once the machine is enrolled.
//
// A remote is enrolled once (POST /remotes/enroll), authorized by its
// owner's login or a key that may enroll remotes; the daemon sends the
// public half of an Ed25519 key it made, and the key is pinned on the new
// remote. From then on the daemon signs a short-lived JWT with it for every
// call: header alg EdDSA, kid remote:<id>; claims iss = sub = remote:<id>,
// aud the API's origin, iat, and exp at most MaxTTL after iat. No secret of
// the owner's stays on the machine. It is nodetoken's format with the
// remote: prefix, so an engine's token never reads as a remote's.
package remotetoken

import (
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/inference-sh/goutils/nodetoken"
)

const (
	// SubjectPrefix opens a remote token's kid, iss and sub (Subject).
	SubjectPrefix = "remote:"
	// MaxTTL caps how long after it was issued a token is good for.
	MaxTTL = nodetoken.MaxTTL
)

// ErrInvalid wraps every refusal of a token.
var ErrInvalid = errors.New("invalid remote token")

// Kind is the remote's nodetoken kind: what a verifier or signer for
// remotes is made with.
var Kind = nodetoken.Kind{Name: "remote", Prefix: SubjectPrefix, ErrInvalid: ErrInvalid}

// Subject is remote id's kid, iss and sub.
func Subject(remoteID string) string { return Kind.Subject(remoteID) }

// RemoteOfSubject is the remote a Subject names.
func RemoteOfSubject(subject string) (string, bool) { return Kind.OfSubject(subject) }

// Sign is remoteID's token for the API at audience (an Origin,
// nodetoken.Origin), issued at issuedAt and good for MaxTTL.
func Sign(key ed25519.PrivateKey, remoteID, audience string, issuedAt time.Time) (string, error) {
	return Kind.Sign(key, remoteID, audience, issuedAt)
}

// Kid is the remote a token's header names (kid remote:<id>), read without
// verifying anything: what the API looks the pinned key up by.
func Kid(token string) (remoteID string, ok bool) { return Kind.Kid(token) }

// Verify checks that token is remoteID's, signed by key, for one of
// audiences, and good at now, as nodetoken.Kind.Verify does. Every refusal
// wraps ErrInvalid.
func Verify(token string, key ed25519.PublicKey, remoteID string, audiences []string, now time.Time) error {
	return Kind.Verify(token, key, remoteID, audiences, now)
}
