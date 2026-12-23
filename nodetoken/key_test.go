package nodetoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inference-sh/goutils/fileutil"
)

var testKind = Kind{Name: "machine", Prefix: "machine:", ErrInvalid: errors.New("invalid machine token")}

// claimsOf checks token's signature with key and returns its header and
// claims.
func claimsOf(t *testing.T, key *Key, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", token)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	pub, _ := base64.RawURLEncoding.DecodeString(key.Public())
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("the signature does not verify")
	}
	var header, claims map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		t.Fatal("undecodable token")
	}
	return header, claims
}

// The key is saved for its user alone and read back; a file others can
// read is refused, and no file is no key.
func TestKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg", "machine.key")
	if k, err := LoadKey(path); k != nil || err != nil {
		t.Fatalf("no file: %v, %v", k, err)
	}
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Save(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	back, err := LoadKey(path)
	if err != nil || back.Public() != k.Public() {
		t.Fatalf("read back: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(path); !errors.Is(err, fileutil.ErrNotPrivate) {
		t.Fatalf("a key others can read: %v", err)
	}
	if _, err := ParseKey([]byte("nope")); err == nil {
		t.Fatal("parsed a non-key")
	}
}

// A token names the machine and the API's origin, and lives under MaxTTL
// from an iat already past; it is kept while it has half its life.
func TestSignerToken(t *testing.T) {
	k, _ := NewKey()
	s, err := NewSigner(testKind, k, "m-1", "https://API.example.test/v1/")
	if err != nil {
		t.Fatal(err)
	}
	if s.ID() != "m-1" {
		t.Fatalf("ID %q", s.ID())
	}
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	header, claims := claimsOf(t, k, s.Bearer())
	if header["alg"] != "EdDSA" || header["kid"] != "machine:m-1" {
		t.Fatalf("header %v", header)
	}
	if aud, _ := claims["aud"].([]any); claims["iss"] != "machine:m-1" || claims["sub"] != "machine:m-1" || len(aud) != 1 || aud[0] != "https://api.example.test" {
		t.Fatalf("claims %v", claims)
	}
	iat, exp := int64(claims["iat"].(float64)), int64(claims["exp"].(float64))
	if iat >= now.Unix() || exp-iat > int64(MaxTTL/time.Second) || exp <= now.Unix() {
		t.Fatalf("iat %d exp %d at %d", iat, exp, now.Unix())
	}

	first := s.Bearer()
	now = now.Add(MaxTTL/2 - time.Second)
	if s.Bearer() != first {
		t.Fatal("signed anew too soon")
	}
	now = now.Add(2 * time.Second)
	if s.Bearer() == first {
		t.Fatal("kept past half its life")
	}
	pub, _ := ParsePublicKey(k.Public())
	if err := testKind.Verify(s.Bearer(), pub, "m-1", []string{"https://api.example.test"}, now); err != nil {
		t.Fatalf("the verifier refuses it: %v", err)
	}
	if _, err := NewSigner(testKind, k, "", "https://api.example.test"); err == nil {
		t.Fatal("a signer for no machine")
	}
	if _, err := NewSigner(testKind, k, "m-1", "not a url"); err == nil {
		t.Fatal("a signer for no API")
	}
	if _, err := NewSigner(testKind, nil, "m-1", "https://api.example.test"); err == nil {
		t.Fatal("a signer with no key")
	}
}

// The API's Date moves the clock tokens are signed on; a sub-second
// difference is not worth a retry.
func TestSignerSyncClock(t *testing.T) {
	k, _ := NewKey()
	s, _ := NewSigner(testKind, k, "m-1", "https://api.example.test")
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	if s.SyncClock(now.Add(300 * time.Millisecond)) {
		t.Fatal("a sub-second skew asked for a retry")
	}
	if !s.SyncClock(now.Add(-10 * time.Minute)) {
		t.Fatal("ten minutes behind changed nothing")
	}
	_, claims := claimsOf(t, k, s.Bearer())
	if got := int64(claims["exp"].(float64)); got > now.Add(-10*time.Minute+MaxTTL).Unix() {
		t.Fatalf("exp %d is on the machine's clock, not the API's", got)
	}
}
