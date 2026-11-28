// Package cgsecure keeps cglight configs encrypted on disk (v2.0 C3).
//
// The app holds a 32-byte key in the OS keystore and hands it to the core with SetKey before a
// start. Once a key is set, every config the core writes (the parsed profile, the generated
// current-config.json and the last start request kept for restarts) is sealed with
// ChaCha20-Poly1305, and sealed content is opened in memory when read. Content without the
// prefix is read as it is, so existing plaintext profiles keep working.
package cgsecure

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Prefix marks sealed content: Prefix + base64(nonce || ciphertext).
const Prefix = "cgenc1:"

// ad binds the ciphertext to this format.
var ad = []byte("cglight-config-at-rest-v1")

var (
	mu  sync.RWMutex
	key []byte
)

var (
	ErrNoKey     = errors.New("cgsecure: config is encrypted but no key is set")
	ErrBadKey    = errors.New("cgsecure: key must be 32 bytes, base64")
	ErrBadSealed = errors.New("cgsecure: encrypted config is damaged or the key is wrong")
)

// SetKey sets the key from standard or URL-safe base64. An empty string clears it.
func SetKey(b64 string) error {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		mu.Lock()
		key = nil
		mu.Unlock()
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(b64, "="))
	}
	if err != nil || len(raw) != chacha20poly1305.KeySize {
		return ErrBadKey
	}
	mu.Lock()
	key = raw
	mu.Unlock()
	return nil
}

// HasKey reports whether writes are sealed.
func HasKey() bool {
	mu.RLock()
	defer mu.RUnlock()
	return key != nil
}

// IsSealed reports whether content carries the sealed prefix.
func IsSealed(content []byte) bool {
	return strings.HasPrefix(string(content), Prefix)
}

// Seal encrypts plain when a key is set and returns it unchanged otherwise.
func Seal(plain []byte) ([]byte, error) {
	mu.RLock()
	k := key
	mu.RUnlock()
	if k == nil {
		return plain, nil
	}
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, plain, ad)
	return []byte(Prefix + base64.StdEncoding.EncodeToString(sealed)), nil
}

// Open decrypts sealed content and returns other content unchanged.
func Open(content []byte) ([]byte, error) {
	if !IsSealed(content) {
		return content, nil
	}
	mu.RLock()
	k := key
	mu.RUnlock()
	if k == nil {
		return nil, ErrNoKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(content[len(Prefix):])))
	if err != nil {
		return nil, ErrBadSealed
	}
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrBadSealed
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], ad)
	if err != nil {
		return nil, ErrBadSealed
	}
	return plain, nil
}

// SealString and OpenString are the string forms used for the settings table.
func SealString(plain string) (string, error) {
	out, err := Seal([]byte(plain))
	return string(out), err
}

func OpenString(content string) (string, error) {
	out, err := Open([]byte(content))
	return string(out), err
}
