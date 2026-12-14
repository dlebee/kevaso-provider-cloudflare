package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/provider"
	"kevaso.com/provider-cloudflare/cloudflare"
)

// The token is the Provider's secret's key token, as systemd hands it to the controller side.
func TestTokenFromTheProvidersSecret(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	if _, err := controller(context.Background(), provider.Config{}); err == nil || !strings.Contains(err.Error(), "secretRef") {
		t.Fatalf("no token: %v", err)
	}
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if err := os.WriteFile(filepath.Join(dir, TokenKey), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := controller(context.Background(), provider.Config{}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty token: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, TokenKey), []byte(" not-a-real-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	impl, err := controller(context.Background(), provider.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := impl.(*cloudflare.Provider)
	if !ok || p.API.Token != "not-a-real-token" {
		t.Fatalf("%T, token as read: %v", impl, ok && p.API.Token == "not-a-real-token")
	}
	// Built only, never called: no request reaches Cloudflare.
	if s := provider.Side(Name, cloudflare.Version, impl); len(s.Services) != 1 || s.Services[0].Interface != "kdi" {
		t.Fatalf("controller side serves %d interfaces, want kdi alone", len(s.Services))
	}
	if _, err := controller(context.Background(), provider.Config{"proxied": "true"}); err == nil || !strings.Contains(err.Error(), "unknown proxied") {
		t.Fatalf("an unknown key: %v", err)
	}
}

// The binary has no node side.
func TestNoNodeSide(t *testing.T) {
	err := provider.Run(context.Background(), Name, cloudflare.Version, provider.Sides{Controller: controller}, []string{"node", "--socket", filepath.Join(t.TempDir(), "s")})
	if err == nil || !strings.Contains(err.Error(), "no node side") {
		t.Fatalf("node side: %v", err)
	}
}

// decode reads a YAML manifest as the API reads its JSON.
func decode(t *testing.T, file string, into any) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(j)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}

// The Provider says what the binary is: KDI on the controller side alone, the secret the token
// is in, a source per Linux CPU for make provider to fill in, and nothing beyond the default
// hardening.
func TestProviderYAML(t *testing.T) {
	var p v1.Provider
	decode(t, "../../provider.yaml", &p)
	if p.Kind != "Provider" || p.Name != Name || p.Spec.Version != cloudflare.Version {
		t.Fatalf("%s %s %s (want Provider %s %s)", p.Kind, p.Name, p.Spec.Version, Name, cloudflare.Version)
	}
	if !slices.Equal(p.Spec.Drivers, []string{"kdi"}) {
		t.Errorf("drivers %v", p.Spec.Drivers)
	}
	if p.Spec.SecretRef == nil || p.Spec.SecretRef.Name != Name {
		t.Errorf("secretRef %+v", p.Spec.SecretRef)
	}
	if err := check(p.Spec.Config); err != nil {
		t.Error(err)
	}
	if p.Spec.NodeSide != nil || len(p.Spec.DevicePrefixes) != 0 {
		t.Errorf("a node side or devices: %+v %v", p.Spec.NodeSide, p.Spec.DevicePrefixes)
	}
	s := p.Side(v1.SideController)
	if s == nil {
		t.Fatal("no controller side")
	}
	if err := s.Needs.Check(Name, v1.SideController); err != nil || s.Needs.Privileged() {
		t.Errorf("controller side needs %+v (%v): it needs nothing beyond the default", s.Needs, err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		src, ok := s.Source("linux", arch)
		if !ok || src.URL != "BASE_URL/kevaso-provider-cloudflare-linux-"+arch || src.SHA256 != "SHA256_"+strings.ToUpper(arch) {
			t.Errorf("linux/%s: %+v (make provider fills BASE_URL and SHA256_%s)", arch, src, strings.ToUpper(arch))
		}
	}
	if p.Spec.ControllerSide.PlacedOn() != v1.PlacementWorkers {
		t.Errorf("controller side on %s", p.Spec.ControllerSide.PlacedOn())
	}
}
