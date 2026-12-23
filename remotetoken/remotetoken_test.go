package remotetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/inference-sh/goutils/enginetoken"
	"github.com/inference-sh/goutils/nodetoken"
)

const api = "https://api.example.test"

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	now := time.Now()
	tok, err := Sign(priv, "rem-1", api, now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := Kid(tok); !ok || id != "rem-1" {
		t.Fatalf("Kid = (%q, %v), want rem-1", id, ok)
	}
	if err := Verify(tok, pub, "rem-1", []string{api}, now); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := Verify(tok, pub, "rem-1", []string{api}, now.Add(MaxTTL+time.Second)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify after expiry = %v, want ErrInvalid", err)
	}
	if err := Verify(tok, pub, "rem-2", []string{api}, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify as another remote = %v, want ErrInvalid", err)
	}
	_, other := newKey(t)
	forged, _ := Sign(other, "rem-1", api, now)
	if err := Verify(forged, pub, "rem-1", []string{api}, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify signed by another key = %v, want ErrInvalid", err)
	}
}

// An engine's token never reads as a remote's, nor a remote's as an
// engine's, even signed by the same key for the same id.
func TestKindsDoNotCross(t *testing.T) {
	pub, priv := newKey(t)
	now := time.Now()
	eng, err := enginetoken.Sign(priv, "x", api, now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := Kid(eng); ok {
		t.Errorf("Kid of an engine token = %q, want none", id)
	}
	if err := Verify(eng, pub, "x", []string{api}, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("Verify of an engine token = %v, want ErrInvalid", err)
	}
	rem, err := Sign(priv, "x", api, now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := enginetoken.Kid(rem); ok {
		t.Errorf("enginetoken.Kid of a remote token = %q, want none", id)
	}
	if err := enginetoken.Verify(rem, pub, "x", []string{api}, now); !errors.Is(err, enginetoken.ErrInvalid) {
		t.Errorf("enginetoken.Verify of a remote token = %v, want enginetoken.ErrInvalid", err)
	}
}

// The shared signer signs remote tokens the verifier takes.
func TestSignerSignsRemoteTokens(t *testing.T) {
	key, err := nodetoken.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := nodetoken.NewSigner(Kind, key, "rem-1", api+"/v1")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nodetoken.ParsePublicKey(key.Public())
	tok := s.Bearer()
	if id, ok := Kid(tok); !ok || id != "rem-1" {
		t.Fatalf("Kid = %q, %v", id, ok)
	}
	if err := Verify(tok, pub, "rem-1", []string{api}, time.Now()); err != nil {
		t.Fatal(err)
	}
}
