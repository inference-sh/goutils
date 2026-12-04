package crypto

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"
)

func TestHybridRoundtrip(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"HF_TOKEN":"hf_abc123","API_KEY":"sk-secret"}`)

	ct, ok, err := HybridEncrypt(string(kp.PublicKey), plaintext)
	if err != nil || !ok {
		t.Fatalf("HybridEncrypt: ok=%v err=%v", ok, err)
	}
	got, err := kp.HybridDecrypt(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("roundtrip: got %q", got)
	}
}

// The public key an engine registers must still work for a reader that knows
// only ECIES (an API built before the hybrid scheme).
func TestHybridKeyPair_ECIESStillWorks(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !HasHybridKey(string(kp.PublicKey)) {
		t.Fatal("generated public key has no hybrid block")
	}
	first, _ := pem.Decode(kp.PublicKey)
	if first == nil || first.Type != "PUBLIC KEY" {
		t.Fatalf("first block must be the ECDSA key, got %+v", first)
	}
	ct, err := ECIESEncrypt(string(kp.PublicKey), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ECIESDecrypt(string(kp.PrivateKey), ct)
	if err != nil || string(got) != "secret" {
		t.Fatalf("ecies with bundled key: %q %v", got, err)
	}
}

func TestHybridEncrypt_NoHybridKey(t *testing.T) {
	kp, _ := GenerateKeyPair()
	first, _ := pem.Decode(kp.PublicKey)
	ecdsaOnly := string(pem.EncodeToMemory(first))

	ct, ok, err := HybridEncrypt(ecdsaOnly, []byte("x"))
	if ok || err != nil || ct != nil {
		t.Fatalf("an ECDSA-only key must report ok=false: ok=%v err=%v", ok, err)
	}
	if HasHybridKey(ecdsaOnly) {
		t.Fatal("HasHybridKey on an ECDSA-only key")
	}
}

// A hybrid block that does not parse is an error, never a quiet fallback.
func TestHybridEncrypt_BadHybridBlockFails(t *testing.T) {
	kp, _ := GenerateKeyPair()
	first, _ := pem.Decode(kp.PublicKey)
	bad := string(pem.EncodeToMemory(first)) +
		string(pem.EncodeToMemory(&pem.Block{Type: HybridPEMType, Bytes: []byte("short")}))

	_, ok, err := HybridEncrypt(bad, []byte("x"))
	if err == nil || !ok {
		t.Fatalf("want an error for a malformed hybrid block, got ok=%v err=%v", ok, err)
	}
}

func TestHybridDecrypt_WrongKeyAndTamper(t *testing.T) {
	kp1, _ := GenerateKeyPair()
	kp2, _ := GenerateKeyPair()
	ct, _, err := HybridEncrypt(string(kp1.PublicKey), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kp2.HybridDecrypt(ct); err == nil {
		t.Fatal("decrypt with the wrong key succeeded")
	}
	ct[len(ct)-1] ^= 1
	if _, err := kp1.HybridDecrypt(ct); err == nil {
		t.Fatal("decrypt of a tampered ciphertext succeeded")
	}
	if _, err := kp1.HybridDecrypt([]byte("tiny")); err == nil {
		t.Fatal("decrypt of a short ciphertext succeeded")
	}
}

func TestHybridDecrypt_NoKey(t *testing.T) {
	var nilKP *KeyPair
	if _, err := nilKP.HybridDecrypt([]byte("x")); err == nil {
		t.Fatal("nil key pair")
	}
	kp, _ := GenerateKeyPair()
	kp.Cleanup()
	if _, err := kp.HybridDecrypt([]byte("x")); err == nil || !strings.Contains(err.Error(), "no hybrid key") {
		t.Fatalf("after Cleanup: %v", err)
	}
}
