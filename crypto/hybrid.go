package crypto

import (
	"crypto/hpke"
	"encoding/pem"
	"errors"
	"fmt"
)

// HybridPEMType is the PEM block an engine appends to its public key to say
// it also reads hybrid ciphertexts. The block holds the HPKE serialized
// public key of the MLKEM768-P256 KEM (ML-KEM-768 and ECDH P-256 combined):
// a ciphertext stays closed unless both are broken.
//
// The block follows the ECDSA "PUBLIC KEY" block in the same string, so a
// reader that knows only ECIES takes the first block and is unchanged.
const HybridPEMType = "HPKE MLKEM768-P256 PUBLIC KEY"

// hybridInfo binds a ciphertext to this use, so one made for another purpose
// under the same key does not open here.
var hybridInfo = []byte("inference.sh/engine-secrets/hpke/v1")

func hybridKEM() hpke.KEM { return hpke.MLKEM768P256() }

// generateHybridKey makes a hybrid key and the PEM block of its public half.
func generateHybridKey() (hpke.PrivateKey, []byte, error) {
	priv, err := hybridKEM().GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("hybrid: generate key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: HybridPEMType, Bytes: priv.PublicKey().Bytes()})
	return priv, block, nil
}

// hybridPublicKey finds the hybrid public key in a PEM string. found is false
// when the string has no hybrid block. A hybrid block that does not parse is
// an error: the caller must not fall back to a weaker scheme because of it.
func hybridPublicKey(pubKeyPEM string) (pub hpke.PublicKey, found bool, err error) {
	rest := []byte(pubKeyPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, false, nil
		}
		if block.Type != HybridPEMType {
			continue
		}
		pub, err = hybridKEM().NewPublicKey(block.Bytes)
		if err != nil {
			return nil, true, fmt.Errorf("hybrid: parse public key: %w", err)
		}
		return pub, true, nil
	}
}

// HasHybridKey reports whether pubKeyPEM carries a hybrid public key block.
func HasHybridKey(pubKeyPEM string) bool {
	_, found, _ := hybridPublicKey(pubKeyPEM)
	return found
}

// HybridEncrypt encrypts plaintext to the hybrid key in pubKeyPEM
// (HPKE base mode, MLKEM768-P256, HKDF-SHA256, AES-256-GCM).
// ok is false, with no error, when pubKeyPEM has no hybrid key: the recipient
// reads ECIES only.
func HybridEncrypt(pubKeyPEM string, plaintext []byte) (ciphertext []byte, ok bool, err error) {
	pub, found, err := hybridPublicKey(pubKeyPEM)
	if err != nil {
		return nil, true, err
	}
	if !found {
		return nil, false, nil
	}
	ciphertext, err = hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), hybridInfo, plaintext)
	if err != nil {
		return nil, true, fmt.Errorf("hybrid: seal: %w", err)
	}
	return ciphertext, true, nil
}

// HybridDecrypt opens a ciphertext made by HybridEncrypt for this key pair.
func (kp *KeyPair) HybridDecrypt(ciphertext []byte) ([]byte, error) {
	if kp == nil || kp.hybrid == nil {
		return nil, errors.New("hybrid: key pair has no hybrid key")
	}
	plaintext, err := hpke.Open(kp.hybrid, hpke.HKDFSHA256(), hpke.AES256GCM(), hybridInfo, ciphertext)
	if err != nil {
		return nil, errors.New("hybrid: decrypt failed (wrong key or tampered data)")
	}
	return plaintext, nil
}
