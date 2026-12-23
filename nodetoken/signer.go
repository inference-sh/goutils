package nodetoken

import (
	"fmt"
	"sync"
	"time"
)

// Signer signs one machine's tokens of one Kind for one API: it is the
// machine's credential (its Bearer), and follows the API's clock
// (SyncClock).
type Signer struct {
	kind     Kind
	key      *Key
	id       string
	audience string

	mu     sync.Mutex
	offset time.Duration // the API's clock less ours
	token  string
	signed time.Time // on the API's clock
	now    func() time.Time
}

// NewSigner signs id's tokens of kind with key for the API at apiURL.
func NewSigner(kind Kind, key *Key, id, apiURL string) (*Signer, error) {
	if key == nil {
		return nil, fmt.Errorf("a %s signer needs its key", kind.Name)
	}
	if id == "" {
		return nil, fmt.Errorf("a %s signer needs its %s id", kind.Name, kind.Name)
	}
	aud := Origin(apiURL)
	if aud == "" {
		return nil, fmt.Errorf("invalid API URL %q", apiURL)
	}
	return &Signer{kind: kind, key: key, id: id, audience: aud, now: time.Now}, nil
}

// ID is the machine the signer signs for.
func (s *Signer) ID() string { return s.id }

// Bearer is a token good for at least half of MaxTTL: the last one while
// it is, else a new one. "" only when signing fails, which NewSigner's
// checks rule out.
func (s *Signer) Bearer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Add(s.offset)
	if s.token != "" && now.Sub(s.signed) < MaxTTL/2 && !now.Before(s.signed) {
		return s.token
	}
	// iat is a second back: the API refuses a token issued in its future,
	// and a clock a fraction of a second ahead would otherwise round into
	// it.
	token, err := s.kind.Sign(s.key.priv, s.id, s.audience, now.Add(-time.Second))
	if err != nil {
		return ""
	}
	s.token, s.signed = token, now
	return s.token
}

// SyncClock takes the API's clock from the Date of an answer that refused
// a token, and reports whether that changed which tokens it signs (the
// offset moved by a second or more): only then is the request worth
// sending again.
func (s *Signer) SyncClock(apiDate time.Time) bool {
	if apiDate.IsZero() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	offset := apiDate.Sub(s.now())
	moved := offset-s.offset >= time.Second || s.offset-offset >= time.Second
	s.offset = offset
	s.token = "" // signed again on the API's clock
	return moved
}
