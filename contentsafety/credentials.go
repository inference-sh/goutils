package contentsafety

// Placeholders written in place of a match.
const (
	redactedCredential = "[REDACTED]"
	removedToken       = "[REMOVED_SPECIAL_TOKEN]"
)

// credentialRules match structured secret formats. Unlike the behavioural
// rules they are precise enough to rewrite content, so they carry CleanSafe.
//
// The bar for admission here is a distinctive prefix or a fixed shape that
// cannot plausibly occur in prose. A bare 32-character hex string does not
// qualify, however often it is a real key: redacting it would corrupt
// checksums, commit hashes, and UUIDs in ordinary documents.
func credentialRules() []rule {
	return []rule{
		{
			ID:          "INF-CRED-001",
			Severity:    SeverityCritical,
			Description: "inference.sh API key",
			Sets:        Credentials,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: redactedCredential,
			// "1nfsh-" + a lowercased ULID (Crockford base32, no i/l/o/u).
			Patterns: compilePatterns(`\b1nfsh-[0-9a-hjkmnp-tv-z]{26}\b`),
		},
		{
			ID:          "INF-CRED-002",
			Severity:    SeverityCritical,
			Description: "inference.sh session or invite token",
			Sets:        Credentials,
			// Detect-only by design. Invite tokens are two concatenated lowercased
			// ULIDs with no distinctive prefix, so the pattern is just "52 base32
			// characters" — the same shape as a hash or a long identifier. That
			// fails the admission bar above, so it is reported for a human but
			// never rewritten.
			Verbs:    DetectOnly,
			Patterns: compilePatterns(`\b[0-9a-hjkmnp-tv-z]{52}\b`),
		},
		{
			ID:          "INF-CRED-006",
			Severity:    SeverityCritical,
			Description: "inference.sh session token in a bearer credential",
			Sets:        Credentials,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: redactedCredential,
			// The INF-CRED-002 shape where the text itself says it is a
			// credential: after "Bearer". That context is what the bare shape
			// lacks, so this one may rewrite.
			Patterns: compilePatterns(`(?i)\bbearer\s+[0-9a-hjkmnp-tv-z]{52}\b`),
		},
		{
			ID:          "INF-CRED-007",
			Severity:    SeverityCritical,
			Description: "inference.sh session or invite token in a token-labelled field",
			Sets:        Credentials,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: redactedCredential,
			// The INF-CRED-002 shape after a label that names it a token:
			// magic-link and account-link URLs (#token=, ?token=), invite
			// links, and "token": / session_token= fields in text. The label
			// is the context the bare shape lacks. Only the value is replaced
			// (the secret group), so a URL or a JSON document stays well formed.
			Patterns: compilePatterns(`(?i)\b(?:\w*token|invite\w*|session\w*)["']?\s*[=:]\s*["']?(?P<secret>[0-9a-hjkmnp-tv-z]{52})\b`),
		},
		{
			ID:          "INF-CRED-008",
			Severity:    SeverityCritical,
			Description: "inference.sh session or invite token in served content",
			Sets:        SessionTokens,
			Verbs:       CleanSafe,
			Placeholder: redactedCredential,
			// The bare INF-CRED-002 shape, narrowed to what id.GenerateID
			// concatenations produce: each 26-character half is a ULID, whose
			// first character is 0-7. Not in Credentials or AllRules, because
			// a generic scrubber would corrupt the occasional base32 hash. A
			// caller opts in where its output is shared with other people
			// (served skills and knowledge), and there a live token is worth
			// more to an attacker than the rare hash it might mask.
			Patterns: compilePatterns(`\b[0-7][0-9a-hjkmnp-tv-z]{25}[0-7][0-9a-hjkmnp-tv-z]{25}\b`),
		},
		{
			ID:          "INF-CRED-003",
			Severity:    SeverityCritical,
			Description: "Third-party provider credential",
			Sets:        Credentials,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: redactedCredential,
			Patterns:    redactionPatterns(),
		},
		{
			ID:          "INF-CRED-004",
			Severity:    SeverityWarning,
			Description: "Conference join URL with embedded passcode",
			Sets:        MeetingSecrets,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: redactedCredential,
			Patterns: compilePatterns(
				`(?i)(?:\?|&)pwd=[A-Za-z0-9._-]+`,
				`(?i)(?:\?|&)passcode=[A-Za-z0-9._-]+`,
			),
		},
	}
}

// specialTokenRules match chat-template delimiters. Left intact in content that
// reaches a model, they can terminate the current message and open a new one
// with a forged role, which is why they are rewritten rather than only
// reported.
func specialTokenRules() []rule {
	return []rule{
		{
			ID:          "INF-TOK-001",
			Severity:    SeverityCritical,
			Description: "Chat template delimiter — could forge a role boundary in a model's context",
			Sets:        SpecialTokens,
			Verbs:       DetectOnly | CleanSafe,
			Placeholder: removedToken,
			Patterns: compilePatterns(
				`<\|im_start\|>`, `<\|im_end\|>`,
				`<\|endoftext\|>`, `<\|begin_of_text\|>`, `<\|end_of_text\|>`,
				`<\|start_header_id\|>`, `<\|end_header_id\|>`,
				`<\|eot_id\|>`, `<\|eom_id\|>`, `<\|python_tag\|>`,
				`<\|channel\|>`, `<\|message\|>`, `<\|return\|>`, `<\|call\|>`,
				`<\|reserved_special_token_\d+\|>`,
				`\[/?INST\]`, `<</?SYS>>`,
				`<start_of_turn>`, `<end_of_turn>`,
			),
		},
	}
}
