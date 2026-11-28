package cgsecure

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func testKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func TestSealOpen(t *testing.T) {
	t.Cleanup(func() { _ = SetKey("") })
	plain := []byte(`{"outbounds":[{"type":"vless","uuid":"secret"}]}`)

	out, err := Seal(plain)
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("without a key Seal must pass through: %s %v", out, err)
	}

	if err := SetKey(testKey(7)); err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(plain)
	if err != nil || !IsSealed(sealed) || bytes.Contains(sealed, []byte("secret")) {
		t.Fatalf("sealed content leaks or lacks prefix: %s %v", sealed, err)
	}
	again, _ := Seal(plain)
	if bytes.Equal(sealed, again) {
		t.Fatal("nonce must be random")
	}
	opened, err := Open(sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("round trip failed: %s %v", opened, err)
	}
	if got, _ := Open(plain); !bytes.Equal(got, plain) {
		t.Fatal("plaintext must be read as it is")
	}

	_ = SetKey(testKey(8))
	if _, err := Open(sealed); err != ErrBadSealed {
		t.Fatalf("wrong key: %v", err)
	}
	_ = SetKey("")
	if _, err := Open(sealed); err != ErrNoKey {
		t.Fatalf("no key: %v", err)
	}
	if err := SetKey("c2hvcnQ="); err != ErrBadKey {
		t.Fatalf("short key: %v", err)
	}
}
