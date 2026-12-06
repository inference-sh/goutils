package contentsafety

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/inference-sh/goutils/id"
)

// Field names that mean a credential under the spellings third-party payloads
// use: bearer_token, apikey, and the acronym form APIKey.
func TestClassifyKey_credentialAliases(t *testing.T) {
	for _, key := range []string{"bearer_token", "bearerToken", "apikey", "APIKey", "ApiKey", "apiKey", "X-API-Key", "x-api-key"} {
		if got := ClassifyKey(nil, key); got != ClassSecret {
			t.Errorf("ClassifyKey(%q) = %v, want ClassSecret", key, got)
		}
	}
	in := `{"APIKey":"opaque-one","bearer_token":"opaque-two","id":"abc123"}`
	out, _ := CleanJSON(json.RawMessage(in), Credentials)
	for _, gone := range []string{"opaque-one", "opaque-two"} {
		if strings.Contains(string(out), gone) {
			t.Errorf("%q survived: %s", gone, out)
		}
	}
	if !strings.Contains(string(out), "abc123") {
		t.Errorf("id was redacted: %s", out)
	}
}

// Every PEM private key header, not only RSA and PKCS#8.
func TestPrivateKeyHeaders(t *testing.T) {
	for _, kind := range []string{"", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "} {
		pem := "-----BEGIN " + kind + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + kind + "PRIVATE KEY-----"
		if got := Redact("key:\n" + pem); strings.Contains(got, "MIIEvQIBADAN") {
			t.Errorf("%sPRIVATE KEY body survived Redact: %s", kind, got)
		}
		if got, _ := Clean("key:\n"+pem, Credentials); strings.Contains(got, "MIIEvQIBADAN") {
			t.Errorf("%sPRIVATE KEY body survived Clean: %s", kind, got)
		}
		if !findingIDs(Detect(pem, HiddenContent).Findings)["INF-SEC-009"] {
			t.Errorf("%sPRIVATE KEY not detected by INF-SEC-009", kind)
		}
	}
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGabcdefBCADExampleBody\n-----END PGP PRIVATE KEY BLOCK-----"
	if got := Redact(pgp); strings.Contains(got, "lQOYBGabcdef") {
		t.Errorf("PGP private key block survived Redact: %s", got)
	}
	// A public key or a certificate is not a secret.
	pub := "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQY\n-----END PUBLIC KEY-----"
	if got := Redact(pub); got != pub {
		t.Errorf("public key was rewritten: %s", got)
	}
}

// A session token (two ULIDs, no prefix) is only reported, because the bare
// shape is also a hash's; after "Bearer" it is a credential and is rewritten.
func TestClean_sessionTokenInBearerContext(t *testing.T) {
	token := "01hzy3v9k2m4n6p8q0r1s2t3v4" + "01hzy3v9k2m4n6p8q0r1s2t3v5"
	if len(token) != 52 {
		t.Fatalf("token is %d characters", len(token))
	}

	out, findings := Clean("curl -H 'Authorization: Bearer "+token+"' https://api.inference.sh/me", Credentials)
	if strings.Contains(out, token) {
		t.Errorf("bearer session token survived: %s", out)
	}
	if !findingIDs(findings)["INF-CRED-006"] {
		t.Errorf("expected INF-CRED-006, got %v", findings)
	}
	if !strings.Contains(out, "https://api.inference.sh/me") {
		t.Errorf("the rest of the line was consumed: %s", out)
	}

	bare := "sha256 (base32): " + token
	out, _ = Clean(bare, Credentials)
	if out != bare {
		t.Errorf("a bare 52-character string was rewritten: %s", out)
	}
	if !findingIDs(Detect(bare, Credentials).Findings)["INF-CRED-002"] {
		t.Errorf("a bare token is still reported")
	}
}

// A token in a token-labelled field (magic-link #token=, account-link
// ?token=, a "token": value) is a credential wherever it appears. Only the
// value is replaced, so URLs keep their parameter and JSON stays valid.
func TestClean_sessionTokenInLabelledField(t *testing.T) {
	token := id.GenerateID() + id.GenerateID()
	for _, tt := range []struct{ in, want string }{
		{"https://app.inference.sh/auth/magic-link/verify#token=" + token, "https://app.inference.sh/auth/magic-link/verify#token=[REDACTED]"},
		{"https://api.inference.sh/auth/link-account?token=" + token + "&next=/", "https://api.inference.sh/auth/link-account?token=[REDACTED]&next=/"},
		{`{"invite_token": "` + token + `"}`, `{"invite_token": "[REDACTED]"}`},
		{`{"token":"` + token + `"}`, `{"token":"[REDACTED]"}`},
		{"session_token=" + token, "session_token=[REDACTED]"},
		{"Token: " + token, "Token: [REDACTED]"},
	} {
		out, findings := Clean(tt.in, Credentials)
		if out != tt.want {
			t.Errorf("Clean(%q) = %q, want %q", tt.in, out, tt.want)
		}
		if !findingIDs(findings)["INF-CRED-007"] {
			t.Errorf("expected INF-CRED-007 for %q, got %v", tt.in, findings)
		}
	}

	// Plain-text Clean over NDJSON (how cassettes scrub streamed chunks)
	// must leave every line a valid JSON document.
	ndjson := `{"type":"invite","token":"` + token + `"}` + "\n" +
		`{"session_token": "` + token + `", "n": 1}` + "\n"
	out, _ := Clean(ndjson, Credentials)
	if strings.Contains(out, token) {
		t.Errorf("token survived in NDJSON: %s", out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !json.Valid([]byte(line)) {
			t.Errorf("redacted NDJSON line is not valid JSON: %s", line)
		}
	}
}

// Served knowledge opts into SessionTokens: a bare generated token is
// rewritten there, while the generic Credentials scrub still leaves it.
func TestClean_bareSessionTokenInServedContent(t *testing.T) {
	for range 64 {
		token := id.GenerateID() + id.GenerateID()
		in := "paste this to log in: " + token + " (expires in 15m)"
		out, findings := Clean(in, Credentials|SessionTokens)
		if strings.Contains(out, token) {
			t.Fatalf("bare session token survived served-content redaction: %s", out)
		}
		if !findingIDs(findings)["INF-CRED-008"] {
			t.Fatalf("expected INF-CRED-008, got %v", findings)
		}
		if !strings.Contains(out, "(expires in 15m)") {
			t.Fatalf("surrounding text was consumed: %s", out)
		}
		if out, _ := Clean(in, Credentials); out != in {
			t.Fatalf("Credentials alone rewrote a bare token: %s", out)
		}
	}
	// A 52-character base32 string that is not two ULIDs (first character
	// of a half above 7) is left alone.
	hash := "8" + strings.Repeat("a", 25) + "9" + strings.Repeat("b", 25)
	if out, _ := Clean(hash, Credentials|SessionTokens); out != hash {
		t.Errorf("non-ULID 52-character string was rewritten: %s", out)
	}
	if SessionTokens&(AllRules|ToolResultRules|ActiveHTML) != 0 {
		t.Errorf("SessionTokens overlaps another family")
	}
}
