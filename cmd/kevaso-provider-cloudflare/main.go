// Command kevaso-provider-cloudflare is Kevaso's Cloudflare provider: the controller side of one
// Provider (provider.yaml), which kevasod runs as a hardened systemd unit:
//
//	kevaso-provider-cloudflare controller --socket /run/kevaso/providers/cloudflare/controller.sock --config FILE
//
// It serves KDI (DNS provider cloudflare), calling the Cloudflare API with the token from the
// Provider's secret (its key token, which systemd hands to that side alone: never argv or the
// environment). It has no node side: nothing runs on every worker.
//
// FILE is the Provider's spec.config; it takes no keys yet.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"kevaso.com/core/sdk/provider"
	"kevaso.com/provider-cloudflare/cloudflare"
)

// Name is the provider's name (its Provider's metadata.name, and the side's in GetInfo).
const Name = "cloudflare"

// TokenKey is the key of the Provider's secret that holds the Cloudflare API token.
const TokenKey = "token"

// Keys are the spec.config keys it reads: none yet.
var Keys = map[string]string{}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(cloudflare.Version)
		return
	}
	provider.Main(Name, cloudflare.Version, provider.Sides{Controller: controller})
}

// check refuses a key it doesn't know (a misspelling would otherwise go unnoticed).
func check(c provider.Config) error {
	var unknown []string
	for k := range c {
		if _, ok := Keys[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	known := make([]string, 0, len(Keys))
	for k := range Keys {
		known = append(known, k)
	}
	sort.Strings(known)
	if len(known) == 0 {
		return fmt.Errorf("spec.config: unknown %s (it takes no keys)", strings.Join(unknown, ", "))
	}
	return fmt.Errorf("spec.config: unknown %s (known: %s)", strings.Join(unknown, ", "), strings.Join(known, ", "))
}

// controller is the controller side: the Cloudflare API, with the token of the Provider's secret.
func controller(_ context.Context, c provider.Config) (any, error) {
	if err := check(c); err != nil {
		return nil, err
	}
	token, err := provider.Credential(TokenKey)
	if errors.Is(err, provider.ErrNoCredential) {
		return nil, errors.New("no Cloudflare token: the Provider's secretRef names a Secret in kevaso-system with the key token " +
			"(kvo create secret cloudflare -n kevaso-system --from-file token=FILE)")
	}
	if err != nil {
		return nil, err
	}
	t := strings.TrimSpace(string(token))
	if t == "" {
		return nil, errors.New("the Cloudflare token (the Provider's secret, key token) is empty")
	}
	return cloudflare.New(t), nil
}
