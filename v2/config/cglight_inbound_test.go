package config

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hiddify/hiddify-core/v2/cgsecure"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	dns "github.com/sagernet/sing-dns"
)

func inboundTypes(hopt *HiddifyOptions) []string {
	var options option.Options
	setInbound(&options, hopt)
	var types []string
	for _, in := range options.Inbounds {
		types = append(types, in.Type+":"+in.Tag)
	}
	return types
}

func TestDisableMixedInboundInVPNMode(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.DisableMixedInbound = true

	got := strings.Join(inboundTypes(hopt), ",")
	if strings.Contains(got, C.TypeMixed) || strings.Contains(got, InboundDirectTag) {
		t.Fatalf("VPN mode must not open local ports: %s", got)
	}
	if !strings.Contains(got, C.TypeTun) {
		t.Fatalf("TUN inbound missing: %s", got)
	}

	// 分享到局域网时照旧
	hopt.AllowConnectionFromLAN = true
	if got := strings.Join(inboundTypes(hopt), ","); !strings.Contains(got, C.TypeMixed) {
		t.Fatalf("LAN sharing needs the mixed inbound: %s", got)
	}

	// 系统代理模式（没有 TUN）照旧
	hopt.AllowConnectionFromLAN = false
	hopt.EnableTun = false
	if got := strings.Join(inboundTypes(hopt), ","); !strings.Contains(got, C.TypeMixed) {
		t.Fatalf("proxy mode needs the mixed inbound: %s", got)
	}
}

func TestReadContentOpensSealedConfig(t *testing.T) {
	t.Cleanup(func() { _ = cgsecure.SetKey("") })
	if err := cgsecure.SetKey(base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatal(err)
	}
	sealed, _ := cgsecure.Seal([]byte(`{"outbounds":[]}`))
	path := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadContent(context.Background(), &ReadOptions{Path: path})
	if err != nil || string(got) != `{"outbounds":[]}` {
		t.Fatalf("got %q %v", got, err)
	}
}

func tunAddresses(hopt *HiddifyOptions) []string {
	var options option.Options
	setInbound(&options, hopt)
	var out []string
	for _, in := range options.Inbounds {
		if tun, ok := in.Options.(*option.TunInboundOptions); ok {
			for _, a := range tun.Address {
				out = append(out, a.String())
			}
		}
	}
	return out
}

func TestIPv4OnlyKeepsIPv6OutOfTun(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableTun = true
	hopt.IPv6Mode = option.DomainStrategy(dns.DomainStrategyUseIPv4)
	applyIPv6Mode(hopt)
	for _, a := range tunAddresses(hopt) {
		if strings.Contains(a, ":") {
			t.Fatalf("ipv4_only must not give the TUN an IPv6 address: %v", tunAddresses(hopt))
		}
	}
	if hopt.RemoteDnsDomainStrategy != option.DomainStrategy(dns.DomainStrategyUseIPv4) ||
		hopt.DirectDnsDomainStrategy != option.DomainStrategy(dns.DomainStrategyUseIPv4) {
		t.Fatalf("ipv4_only must make as-is DNS IPv4-only, got remote=%v direct=%v",
			hopt.RemoteDnsDomainStrategy, hopt.DirectDnsDomainStrategy)
	}

	// 用户手动选的 DNS 策略不动
	hopt = DefaultHiddifyOptions()
	hopt.IPv6Mode = option.DomainStrategy(dns.DomainStrategyUseIPv4)
	hopt.RemoteDnsDomainStrategy = option.DomainStrategy(dns.DomainStrategyPreferIPv4)
	applyIPv6Mode(hopt)
	if hopt.RemoteDnsDomainStrategy != option.DomainStrategy(dns.DomainStrategyPreferIPv4) {
		t.Fatalf("explicit DNS strategy was overridden")
	}
}
