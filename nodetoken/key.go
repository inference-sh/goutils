package nodetoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/inference-sh/goutils/fileutil"
)

// Key is a machine's signing key: the Ed25519 key it enrolled with the API
// and signs its own tokens with (Signer). Its file is PEM (PKCS #8),
// readable by the machine's user alone; the private half never leaves the
// host and is never logged.
type Key struct {
	priv ed25519.PrivateKey
}

// NewKey makes a signing key.
func NewKey() (*Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("make a signing key: %w", err)
	}
	return &Key{priv: priv}, nil
}

// PEM is the key as its file holds it (PKCS #8).
func (k *Key) PEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		panic(err) // an ed25519 key always marshals
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// ParseKey reads a key from its file's content.
func ParseKey(b []byte) (*Key, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return &Key{priv: priv}, nil
}

// Public is the key's public half as the API takes it (EncodePublicKey).
func (k *Key) Public() string {
	return EncodePublicKey(k.priv.Public().(ed25519.PublicKey))
}

// Fingerprint is a short fingerprint of the public key, for logs.
func (k *Key) Fingerprint() string { return Fingerprint(k.Public()) }

// LoadKey reads the key at path: (nil, nil) when there is none. A key file
// that is not the user's own, or that anyone else can read or write, is
// refused (fileutil.ReadPrivateFile): the error wraps
// fileutil.ErrNotPrivate.
func LoadKey(path string) (*Key, error) { return LoadKeyOf(path, os.Geteuid()) }

// LoadKeyOf is LoadKey as the machine run as user uid answers it, asked by
// another user (a setup run as root, about the service user's key).
func LoadKeyOf(path string, uid int) (*Key, error) {
	b, err := fileutil.ReadPrivateFileOf(path, uid)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k, err := ParseKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Save writes k to path, 0600, atomically, making its directory (0700).
func (k *Key) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return fileutil.WriteFileAtomic(path, bytes.NewReader(k.PEM()), 0o600)
}
