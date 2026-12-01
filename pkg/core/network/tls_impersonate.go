package network

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	utls "github.com/refraction-networking/utls"
	"go.uber.org/zap"
)

// TLS ClientHello impersonation modes for target traffic (--tls-impersonate).
//
// Off is Go's crypto/tls ClientHello, which bot-management products (Cloudflare,
// Akamai, DataDome, ...) know as a non-browser JA3/JA4. Chrome sends a current
// Chrome ClientHello through utls; Random sends a randomized one per connection,
// which matches no published fingerprint blocklist but no browser either.
//
// Only the TLS layer changes. The transport still speaks HTTP/1.1, so ALPN is
// pinned to http/1.1 where Chrome would offer h2 first: JA3 matches Chrome,
// JA4's ALPN field reads h1 where Chrome's reads h2.
const (
	TLSImpersonateOff    = "off"
	TLSImpersonateChrome = "chrome"
	TLSImpersonateRandom = "random"
)

// TLSImpersonateModes lists the accepted --tls-impersonate values.
var TLSImpersonateModes = []string{TLSImpersonateOff, TLSImpersonateChrome, TLSImpersonateRandom}

// chromeHello is the utls parrot behind TLSImpersonateChrome: the newest Chrome
// ClientHello the vendored utls carries.
var chromeHello = utls.HelloChrome_133

// normalizeTLSImpersonate maps a mode to its canonical spelling; "" and any
// unknown value are Off, so a caller that skipped validation keeps the stock
// handshake rather than failing every dial.
func normalizeTLSImpersonate(mode string) string {
	switch m := strings.ToLower(strings.TrimSpace(mode)); m {
	case TLSImpersonateChrome, TLSImpersonateRandom:
		return m
	default:
		return TLSImpersonateOff
	}
}

// DialTLSFor returns the TLS dial function the scan transport uses for mode:
// dialTLSResumable for Off, an impersonating dial otherwise.
//
// An impersonated handshake that the server refuses (a TLS alert, a version or
// cipher it does not speak, a reset mid-handshake) is retried once with the
// stock dial, which keeps fastdialer's TLS 1.0 / legacy-cipher reach; that host
// then stays on the stock dial for the rest of the process so it does not pay a
// failed handshake per connection. Dial errors, timeouts and cancellation are
// returned as they are.
func DialTLSFor(d *fastdialer.Dialer, mode string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	stock := dialTLSResumable(d)
	mode = normalizeTLSImpersonate(mode)
	if mode == TLSImpersonateOff {
		return stock
	}
	var stockHosts sync.Map // addr -> struct{}: refused the impersonated hello
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := stockHosts.Load(addr); ok {
			return stock(ctx, network, addr)
		}
		strategy, identity := impersonate.Random, (*impersonate.Identity)(nil)
		if mode == TLSImpersonateChrome {
			// Built per dial: utls shuffles Chrome's extension order when it
			// builds the spec, as Chrome does per connection, so one spec
			// shared by every dial would pin a single JA3 no Chrome sends twice.
			spec, err := utls.UTLSIdToSpec(chromeHello)
			if err != nil {
				return stock(ctx, network, addr)
			}
			id := impersonate.Identity(spec)
			strategy, identity = impersonate.Custom, &id
		}
		conn, err := d.DialTLSWithConfigImpersonate(ctx, network, addr, resumableFastdialerTLS, strategy, identity)
		if err == nil || !impersonationRefused(ctx, err) {
			return conn, err
		}
		if _, loaded := stockHosts.LoadOrStore(addr, struct{}{}); !loaded {
			zap.L().Debug("TLS impersonation refused; using the stock handshake for this host",
				zap.String("addr", addr), zap.String("mode", mode), zap.Error(err))
		}
		return stock(ctx, network, addr)
	}
}

// impersonationRefused reports whether err is the server turning down the
// impersonated handshake, as opposed to the connection failing on its own.
func impersonationRefused(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	return strings.Contains(err.Error(), "tls: ") // alerts and version/cipher mismatches
}
