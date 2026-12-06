package sockettoken

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const otherRelayURL = "wss://relay-2.example.com"

func newReportKey(t *testing.T) ReportKey {
	t.Helper()
	s, err := GenerateReportKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseReportKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// twoRelays is a verifier configured the way the API is: each relay URL
// with its own public key, in configuration form.
func twoRelays(t *testing.T) (a, b ReportKey, v ReportVerifier) {
	t.Helper()
	a, b = newReportKey(t), newReportKey(t)
	keys, err := ParseRelayReportKeys(relayURL + "/=" + a.Public().String() + ", " + otherRelayURL + "=" + b.Public().String())
	if err != nil {
		t.Fatal(err)
	}
	return a, b, ReportVerifier{Relays: keys}
}

func TestReportSigner_RoundTrip(t *testing.T) {
	a, b, v := twoRelays(t)
	for relay, key := range map[string]ReportKey{relayURL: a, otherRelayURL: b} {
		raw, err := ReportSigner{Key: key}.Issue(relay, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.Verify(raw)
		if err != nil || got != relay {
			t.Fatalf("got (%q, %v), want %q", got, err, relay)
		}
	}
}

// Aikido 796585588: a relay's key signs reports for that relay only. Relay
// B, or anyone holding B's key, cannot report as relay A.
func TestReportVerifier_RelayCannotReportAsAnother(t *testing.T) {
	_, b, v := twoRelays(t)
	forged, err := ReportSigner{Key: b}.Issue(relayURL, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if relay, err := v.Verify(forged); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relay B's key reported as %q (err %v)", relay, err)
	}
}

// The shared secret every relay holds authenticates no relay once
// LegacyHS256 is off.
func TestReportVerifier_SharedSecretRefusedWithoutLegacy(t *testing.T) {
	_, _, v := twoRelays(t)
	legacy, err := IssueReportToken(testKeys, relayURL, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(legacy); !errors.Is(err, ErrInvalid) {
		t.Fatalf("HS256 report token accepted without LegacyHS256: %v", err)
	}
	v.LegacyHS256 = testKeys
	if relay, err := v.Verify(legacy); err != nil || relay != relayURL {
		t.Fatalf("LegacyHS256 set: got (%q, %v), want %q", relay, err, relayURL)
	}
}

func TestReportVerifier_UnknownRelay(t *testing.T) {
	_, _, v := twoRelays(t)
	stranger := newReportKey(t)
	raw, err := ReportSigner{Key: stranger}.Issue("wss://stranger.example.com", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("report from an unconfigured relay accepted: %v", err)
	}
}

// A relay's report token is not a socket token, and an API socket token is
// not a report token.
func TestReportKeyTokensDoNotCross(t *testing.T) {
	a, _, v := twoRelays(t)
	report, err := ReportSigner{Key: a}.Issue(relayURL, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub := a.Public()
	sockets := Verifier{Keys: NewKeySet("", []PublicKey{pub})}
	if _, err := sockets.Verify(relayURL, report); !errors.Is(err, ErrInvalid) {
		t.Errorf("report token accepted as a socket token: %v", err)
	}

	// Even a socket token signed with the relay's own key, naming the relay
	// as subject, carries the relay audience, not the report audience.
	socket, err := newGrantToken(jwtEdDSA(), Grant{Socket: relayURL, Role: RoleWorker, Relay: relayURL}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	socket.Header["kid"] = pub.ID
	raw, err := socket.SignedString(edPriv(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(raw); !errors.Is(err, ErrInvalid) {
		t.Errorf("socket token accepted as a report token: %v", err)
	}
}

func TestReportSigner_LegacyWithoutKey(t *testing.T) {
	raw, err := ReportSigner{LegacyHS256: testKeys}.Issue(relayURL, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if relay, err := VerifyReportToken(testKeys, raw); err != nil || relay != relayURL {
		t.Fatalf("got (%q, %v)", relay, err)
	}
}

func TestParseRelayReportKeys(t *testing.T) {
	k := newReportKey(t)
	for _, bad := range []string{"nokey", "=" + k.Public().String(), relayURL + "=notbase64!", relayURL + "=" + b64([]byte("short"))} {
		if _, err := ParseRelayReportKeys(bad); err == nil {
			t.Errorf("ParseRelayReportKeys(%q) accepted", bad)
		}
	}
	got, err := ParseRelayReportKeys("")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	if _, err := ParseReportKey("bm90IGEgc2VlZA"); err == nil {
		t.Error("ParseReportKey accepted a short seed")
	}
}

func jwtEdDSA() jwt.SigningMethod           { return jwt.SigningMethodEdDSA }
func edPriv(k ReportKey) ed25519.PrivateKey { return ed25519.PrivateKey(k) }
