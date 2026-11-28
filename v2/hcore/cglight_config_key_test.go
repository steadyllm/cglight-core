package hcore

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/hiddify/hiddify-core/v2/cgsecure"
)

func TestTakeConfigKeyStripsTheKey(t *testing.T) {
	t.Cleanup(func() { _ = cgsecure.SetKey("") })
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))

	out, err := takeConfigKey(`{"log-level":"warn","` + ConfigKeySetting + `":"` + key + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, key) || strings.Contains(out, ConfigKeySetting) || !strings.Contains(out, "log-level") {
		t.Fatalf("key must not stay in stored settings: %s", out)
	}
	if !cgsecure.HasKey() {
		t.Fatal("key not set")
	}

	same := `{"log-level":"warn"}`
	if out, _ := takeConfigKey(same); out != same {
		t.Fatalf("settings without a key must pass through: %s", out)
	}
	if _, err := takeConfigKey(`{"` + ConfigKeySetting + `":"short"}`); err == nil {
		t.Fatal("bad key must fail")
	}
}
