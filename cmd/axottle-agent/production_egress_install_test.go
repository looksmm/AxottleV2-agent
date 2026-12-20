package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGeneratedWarpRegistration(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	peer := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	source := "[Interface]\nPrivateKey = " + key + "\nAddress = 172.16.0.2/32, 2001:db8::2/128\nDNS = 192.0.2.1\nPostUp = untrusted\n[Peer]\nPublicKey = " + peer + "\nEndpoint = unexpected\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	got, e := nativeWGProfile([]byte(source))
	if e != nil || !managedWGConfig(string(got)) || !strings.Contains(string(got), "Address = 172.16.0.2/32\n") || !strings.Contains(string(got), "PublicKey = "+peer+"\n") || strings.Contains(string(got), "DNS") || strings.Contains(string(got), "unexpected") || strings.Contains(string(got), "::/0") {
		t.Fatal("invalid rendered configuration", e)
	}
	for _, s := range []string{strings.Replace(source, key, "bad", 1), strings.Replace(source, peer, "", 1), strings.Replace(source, "/32", "/8", 1), source + "PublicKey = " + peer} {
		if _, e := nativeWGProfile([]byte(s)); e == nil {
			t.Fatal("accepted invalid registration")
		}
	}
}
func TestPsiphonServiceEndpoints(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		unit, e := psiphonService(host, 1140)
		if e != nil || !strings.Contains(unit, "1140:1080 ") || !strings.Contains(unit, psiphonImage) || strings.Contains(unit, "--network host") {
			t.Fatal(host, e)
		}
	}
	for _, host := range []string{"0.0.0.0", "::", "example.org", "127.0.0.1\nOther="} {
		if _, e := psiphonService(host, 1080); e == nil {
			t.Fatal("accepted unsafe endpoint")
		}
	}
	if _, e := psiphonService("127.0.0.1", 0); e == nil {
		t.Fatal("accepted port zero")
	}
}

func TestWarpSelectionFromNodeCard(t *testing.T) {
	policy := warpControl{Backend: "auto", AllowInstall: true}
	for _, tc := range []struct {
		request   string
		proxy, wg bool
		want      string
	}{
		{"native_wireguard", false, false, "native_wireguard"}, {"auto", true, false, "cloudflare_proxy"},
		{"auto", false, true, "native_wireguard"}, {"auto", true, true, ""},
		{"native_wireguard", true, false, ""}, {"cloudflare_proxy", false, true, ""},
		{"native_wireguard", true, true, "native_wireguard"},
	} {
		c, e := policy.selectBackend(tc.request, tc.proxy, tc.wg)
		if tc.want == "" {
			if e == nil {
				t.Fatal(tc)
			}
			continue
		}
		if e != nil || c.Backend != tc.want || c.validate() != nil || c.AcceptTerms || !c.AllowInstall {
			t.Fatal(tc, e)
		}
	}
}
