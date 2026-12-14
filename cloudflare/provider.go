// Package cloudflare is Kevaso's Cloudflare provider: the controller side, which holds a
// Cloudflare API token and serves one driver (kevaso.com/core/sdk/provider runs it):
//
//   - KDI, DNS provider cloudflare: records in the zones the token can edit, for DNSRecords (an
//     Ingress's host names among them) and ACME DNS-01.
//
// It brings no machines, volumes or load balancers. Every record it writes is unproxied (DNS only,
// the grey cloud): it publishes the address it is given, never Cloudflare's.
package cloudflare

import (
	"context"
	"net/http"
	"time"

	"kevaso.com/core/sdk/kdi"
)

// Version of this provider.
var Version = "0.1.0"

// DNSName is the DNS provider's name (a DNSRecord's and an IngressClass's spec.provider, a dns01
// solver's provider).
const DNSName = "cloudflare"

// Provider is the Cloudflare provider.
type Provider struct {
	API *API
	// CallTimeout bounds every call core makes (default DefaultCallTimeout): past it the call
	// gives up, says so, and core asks again later.
	CallTimeout time.Duration
}

// New returns a provider using token.
func New(token string) *Provider {
	return &Provider{API: &API{Token: token, HTTP: &http.Client{Timeout: RequestTimeout}, UserAgent: "kevaso-provider-cloudflare/" + Version}}
}

func (p *Provider) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	d := p.CallTimeout
	if d <= 0 {
		d = DefaultCallTimeout
	}
	return context.WithTimeout(ctx, d)
}

// DNSProviders implements kdi.DNS.
func (p *Provider) DNSProviders(context.Context) ([]string, error) { return []string{DNSName}, nil }

var _ kdi.DNS = (*Provider)(nil)
