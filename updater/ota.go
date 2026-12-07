// Copyright 2026, Retrocomp Networks Foundation, Inc.
//
// This file is part of RCN endpoint, a user-facing program to make
// management of an RCN endpoint easy.
//
// librcn-api is free software: you can redistribute it and/or
// modify it under the terms of the GNU General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

package updater

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
)

const (
	// OTADomainContext is the fixed domain-separation context for
	// CRYPTO_SUITE_VERSION_V1 hybrid signatures over OTA ReleaseManifests.
	OTADomainContext = "rcn-ota-v1"

	// MaxManifestBytes caps downloaded OTA manifest JSON payloads (64 KiB).
	MaxManifestBytes int64 = 64 << 10

	// MaxArtifactBytes caps downloaded OTA release artifacts (256 MiB),
	// safely accommodating compressed Alpine rootfs update images while staying
	// bounded below DefaultMaxRootfsBytes (512 MiB).
	MaxArtifactBytes int64 = 256 << 20

	// StagedArtifactFilename is the fixed filename written atomically inside
	// stagingDir after full signature and SHA-384 verification succeeds.
	StagedArtifactFilename = "endpoint.staged"

	maxVersionLen      = 128
	maxArtifactNameLen = 255
)

// OTA manifest signing, verification, and staging sentinel errors.
var (
	ErrNilSigner            = errors.New("updater: signer is required")
	ErrNilVerifier          = errors.New("updater: verifier is required")
	ErrNilManifest          = errors.New("updater: release manifest is nil")
	ErrInvalidManifest      = errors.New("updater: invalid release manifest")
	ErrInvalidSuiteVersion  = errors.New("updater: unsupported crypto suite version")
	ErrSizeMismatch         = errors.New("updater: artifact size does not match manifest")
	ErrHashMismatch         = errors.New("updater: artifact SHA-384 digest does not match manifest")
	ErrManifestTooLarge     = errors.New("updater: release manifest exceeds size limit")
	ErrArtifactTooLarge     = errors.New("updater: release artifact exceeds size limit")
	ErrArtifactNameMismatch = errors.New("updater: manifest artifact_name does not match expected artifact")
	ErrDisallowedURL        = errors.New("updater: disallowed download URL")

	ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")

	disallowedOTAPrefixesIPv4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("10.128.0.0/10"),
		netip.MustParsePrefix("10.253.0.0/16"),
		netip.MustParsePrefix("10.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}

	// IANA special-purpose allocations carved out of 2000::/3.
	disallowedOTAPrefixesIPv6Global = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),     // Teredo, PCP, benchmarking, AMT, AS112, ORCHID, ORCHIDv2, DRIP
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4
		netip.MustParsePrefix("3fff::/20"),     // RFC 9637 Documentation
	}
	otaBroadcastIPv4 = netip.MustParseAddr("255.255.255.255")
)

const (
	otaStreamBufSize          = 32 << 10
	maxOTARedirects           = 10
	maxDialIPs                = 8
	defaultTotalDialBudget    = 15 * time.Second
	defaultDialAttemptTimeout = 5 * time.Second
	minDialAttemptTimeout     = 2 * time.Second
	maxDialAttemptTimeout     = 10 * time.Second
)

func computeTotalDialBudget(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultTotalDialBudget
	}
	if timeout > defaultTotalDialBudget {
		return defaultTotalDialBudget
	}
	return timeout
}

func dialAttemptTimeout(ctx context.Context, remainingIPs int) time.Duration {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return defaultDialAttemptTimeout
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0
	}
	perAttempt := remaining / time.Duration(remainingIPs)
	if perAttempt <= 0 {
		return remaining
	}
	if perAttempt > maxDialAttemptTimeout {
		return maxDialAttemptTimeout
	}
	if remainingIPs > 1 && perAttempt < minDialAttemptTimeout && remaining >= minDialAttemptTimeout*2 {
		return minDialAttemptTimeout
	}
	return perAttempt
}

func isLoopbackHTTPBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Host == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func isLoopbackBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func isDisallowedDownloadIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr == otaBroadcastIPv4 {
		return true
	}
	if addr.Is6() {
		if !ipv6GlobalUnicastPrefix.Contains(addr) {
			return true
		}
		for _, p := range disallowedOTAPrefixesIPv6Global {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range disallowedOTAPrefixesIPv4 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func validateDownloadURL(baseURL, targetURL string) error {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid URL %q", ErrDisallowedURL, targetURL)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("%w: empty host in %q", ErrDisallowedURL, targetURL)
	}

	allowLoopback := isLoopbackBaseURL(baseURL)
	if isLoopbackHTTPBaseURL(baseURL) {
		if scheme == "http" {
			addr, parseErr := netip.ParseAddr(host)
			if parseErr != nil || !addr.Unmap().IsLoopback() {
				return fmt.Errorf("%w: http target %q must be loopback when base URL is loopback http", ErrDisallowedURL, targetURL)
			}
			return nil
		}
		if scheme != "https" {
			return fmt.Errorf("%w: unsupported scheme %q", ErrDisallowedURL, scheme)
		}
	} else if scheme != "https" {
		return fmt.Errorf("%w: scheme %q is not https", ErrDisallowedURL, scheme)
	}

	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return fmt.Errorf("%w: local hostname %q is not allowed", ErrDisallowedURL, host)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		unmapped := addr.Unmap().WithZone("")
		if !(allowLoopback && unmapped.IsLoopback()) && isDisallowedDownloadIP(unmapped) {
			return fmt.Errorf("%w: target IP %s is not allowed", ErrDisallowedURL, unmapped)
		}
	}
	return nil
}

func newSafeTransport(base *http.Transport, allowLoopback bool, totalDialBudget time.Duration) *http.Transport {
	return newSafeTransportWithLookup(base, allowLoopback, totalDialBudget, net.DefaultResolver.LookupNetIP)
}

func newSafeTransportWithLookup(
	base *http.Transport,
	allowLoopback bool,
	totalDialBudget time.Duration,
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error),
) *http.Transport {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	totalDialBudget = computeTotalDialBudget(totalDialBudget)
	var transport *http.Transport
	if base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	// Ephemeral per-call transports created by newSafeHTTPClient must not retain
	// pooled idle connections or background read/write goroutines across calls.
	transport.DisableKeepAlives = true

	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
	} else {
		tlsCfg := transport.TLSClientConfig.Clone()
		tlsCfg.MinVersion = tls.VersionTLS13
		transport.TLSClientConfig = tlsCfg
	}

	baseDial := transport.DialContext
	if baseDial == nil {
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		baseDial = dialer.DialContext
	}
	transport.Dial = nil
	transport.DialTLS = nil
	transport.DialTLSContext = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		totalCtx, cancelTotal := context.WithTimeout(ctx, totalDialBudget)
		defer cancelTotal()

		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: split host/port %q: %v", ErrDisallowedURL, addr, err)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			unmapped := ip.Unmap().WithZone("")
			if !(allowLoopback && unmapped.IsLoopback()) && isDisallowedDownloadIP(unmapped) {
				return nil, fmt.Errorf("%w: dial IP %s blocked", ErrDisallowedURL, unmapped)
			}
			return baseDial(totalCtx, network, net.JoinHostPort(unmapped.String(), port))
		}
		ips, err := lookup(totalCtx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no IPs resolved for %q", ErrDisallowedURL, host)
		}
		for _, ip := range ips {
			if isDisallowedDownloadIP(ip) {
				return nil, fmt.Errorf("%w: resolved IP %s for %q is blocked", ErrDisallowedURL, ip, host)
			}
		}
		if len(ips) > maxDialIPs {
			ips = ips[:maxDialIPs]
		}
		var lastErr error
		for i, ip := range ips {
			if ctxErr := totalCtx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			dialCtx := totalCtx
			var cancel context.CancelFunc
			if len(ips) > 1 {
				if timeout := dialAttemptTimeout(totalCtx, len(ips)-i); timeout > 0 {
					dialCtx, cancel = context.WithTimeout(totalCtx, timeout)
				}
			}
			conn, dialErr := baseDial(dialCtx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
			if cancel != nil {
				cancel()
			}
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return transport
}

func newSafeHTTPClient(configured *http.Client, baseURL string, timeout time.Duration) *http.Client {
	allowLoopback := isLoopbackBaseURL(baseURL)
	origCheckRedirect := func(*http.Request, []*http.Request) error { return nil }
	if configured != nil && configured.CheckRedirect != nil {
		origCheckRedirect = configured.CheckRedirect
	}
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxOTARedirects {
			return fmt.Errorf("%w: stopped after %d redirects", ErrDisallowedURL, maxOTARedirects)
		}
		if err := validateDownloadURL(baseURL, req.URL.String()); err != nil {
			return err
		}
		return origCheckRedirect(req, via)
	}

	if configured != nil {
		cloned := *configured
		if cloned.Timeout <= 0 {
			cloned.Timeout = timeout
		}
		dialBudget := computeTotalDialBudget(cloned.Timeout)
		cloned.CheckRedirect = checkRedirect
		switch tr := configured.Transport.(type) {
		case nil:
			cloned.Transport = newSafeTransport(nil, allowLoopback, dialBudget)
		case *http.Transport:
			cloned.Transport = newSafeTransport(tr, allowLoopback, dialBudget)
		default:
			// Preserve custom non-*http.Transport RoundTrippers (e.g. unit test mocks).
		}
		return &cloned
	}

	dialBudget := computeTotalDialBudget(timeout)
	return &http.Client{
		Timeout:       timeout,
		Transport:     newSafeTransport(nil, allowLoopback, dialBudget),
		CheckRedirect: checkRedirect,
	}
}

// ReleaseManifest describes a signed CRYPTO_SUITE_VERSION_V1 OTA release
// artifact authenticated by both ECDSA-P384-SHA384 and ML-DSA-65 under
// OTADomainContext.
type ReleaseManifest struct {
	Version      string `json:"version"`
	SuiteVersion int32  `json:"suite_version"`
	KeyID        string `json:"key_id"`
	ArtifactName string `json:"artifact_name"`
	SHA384Hex    string `json:"sha384_hex"`
	SizeBytes    int64  `json:"size_bytes"`
	ECDSASigB64  string `json:"ecdsa_sig_b64"`
	MLDSASigB64  string `json:"mldsa_sig_b64"`
}

func hasControlChars(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func validateManifestFields(m *ReleaseManifest) ([]byte, error) {
	if m == nil {
		return nil, ErrNilManifest
	}
	if m.SuiteVersion != int32(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1) {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidSuiteVersion, m.SuiteVersion, rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1)
	}
	if m.Version == "" || len(m.Version) > maxVersionLen || hasControlChars(m.Version) {
		return nil, fmt.Errorf("%w: invalid version %q", ErrInvalidManifest, m.Version)
	}
	if m.KeyID == "" || hasControlChars(m.KeyID) {
		return nil, fmt.Errorf("%w: invalid key_id %q", ErrInvalidManifest, m.KeyID)
	}
	if m.ArtifactName == "" || len(m.ArtifactName) > maxArtifactNameLen || hasControlChars(m.ArtifactName) ||
		strings.ContainsAny(m.ArtifactName, `/\`) || strings.Contains(m.ArtifactName, "..") {
		return nil, fmt.Errorf("%w: invalid artifact_name %q", ErrInvalidManifest, m.ArtifactName)
	}
	if m.SizeBytes < 0 {
		return nil, fmt.Errorf("%w: invalid size_bytes %d", ErrInvalidManifest, m.SizeBytes)
	}
	if m.SizeBytes > MaxArtifactBytes {
		return nil, fmt.Errorf("%w: %w: size_bytes %d > %d", ErrInvalidManifest, ErrArtifactTooLarge, m.SizeBytes, MaxArtifactBytes)
	}
	if len(m.SHA384Hex) != sha512.Size384*2 {
		return nil, fmt.Errorf("%w: sha384_hex must be %d hex characters", ErrInvalidManifest, sha512.Size384*2)
	}
	digest, err := hex.DecodeString(m.SHA384Hex)
	if err != nil || len(digest) != sha512.Size384 || hex.EncodeToString(digest) != m.SHA384Hex {
		return nil, fmt.Errorf("%w: sha384_hex must be canonical lowercase hex", ErrInvalidManifest)
	}
	return digest, nil
}

// canonicalManifestPayload builds an unambiguous, injective text representation
// of all authenticated manifest metadata fields. Because every string field is
// validated to reject ASCII control characters (including CR, LF, and NUL),
// line-delimited key=value pairs cannot collide across distinct manifests.
func canonicalManifestPayload(m *ReleaseManifest) ([]byte, []byte, error) {
	digest, err := validateManifestFields(m)
	if err != nil {
		return nil, nil, err
	}
	var sb strings.Builder
	// strings.Builder writes never fail.
	_, _ = fmt.Fprintf(&sb, "version=%s\n", m.Version)
	_, _ = fmt.Fprintf(&sb, "suite_version=%d\n", m.SuiteVersion)
	_, _ = fmt.Fprintf(&sb, "key_id=%s\n", m.KeyID)
	_, _ = fmt.Fprintf(&sb, "artifact_name=%s\n", m.ArtifactName)
	_, _ = fmt.Fprintf(&sb, "size_bytes=%d\n", m.SizeBytes)
	_, _ = fmt.Fprintf(&sb, "sha384_hex=%s\n", m.SHA384Hex)
	return []byte(sb.String()), digest, nil
}

func signManifestDigest(signer *keytable.SignerV1, version, artifactName string, sizeBytes int64, digest []byte) (*ReleaseManifest, error) {
	if signer == nil {
		return nil, ErrNilSigner
	}
	if sizeBytes > MaxArtifactBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrArtifactTooLarge, sizeBytes, MaxArtifactBytes)
	}

	manifest := &ReleaseManifest{
		Version:      version,
		SuiteVersion: int32(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1),
		KeyID:        signer.KeyID(),
		ArtifactName: artifactName,
		SHA384Hex:    hex.EncodeToString(digest),
		SizeBytes:    sizeBytes,
	}

	payload, _, err := canonicalManifestPayload(manifest)
	if err != nil {
		return nil, err
	}

	ecdsaSig, mldsaSig, err := signer.SignPayloadV1(OTADomainContext, payload)
	if err != nil {
		return nil, fmt.Errorf("sign release manifest: %w", err)
	}
	manifest.ECDSASigB64 = base64.StdEncoding.EncodeToString(ecdsaSig)
	manifest.MLDSASigB64 = base64.StdEncoding.EncodeToString(mldsaSig)
	return manifest, nil
}

// SignReleaseManifest computes the SHA-384 digest of artifact, constructs a
// CRYPTO_SUITE_VERSION_V1 ReleaseManifest, and signs its canonical payload
// under OTADomainContext with both ECDSA-P384-SHA384 and ML-DSA-65.
func SignReleaseManifest(signer *keytable.SignerV1, version, artifactName string, artifact []byte) (*ReleaseManifest, error) {
	if signer == nil {
		return nil, ErrNilSigner
	}
	if int64(len(artifact)) > MaxArtifactBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrArtifactTooLarge, len(artifact), MaxArtifactBytes)
	}
	sum := sha512.Sum384(artifact)
	return signManifestDigest(signer, version, artifactName, int64(len(artifact)), sum[:])
}

// SignReleaseManifestReader streams an artifact from r, computing its SHA-384
// digest and byte length without buffering the full payload in memory, and
// signs the resulting CRYPTO_SUITE_VERSION_V1 ReleaseManifest. If maxBytes is
// <= 0 or exceeds MaxArtifactBytes, MaxArtifactBytes is enforced.
func SignReleaseManifestReader(signer *keytable.SignerV1, version, artifactName string, r io.Reader, maxBytes int64) (*ReleaseManifest, error) {
	if signer == nil {
		return nil, ErrNilSigner
	}
	if r == nil {
		return nil, fmt.Errorf("%w: artifact reader is nil", ErrInvalidManifest)
	}
	limit := maxBytes
	if limit <= 0 || limit > MaxArtifactBytes {
		limit = MaxArtifactBytes
	}

	hasher := sha512.New384()
	written, err := io.Copy(hasher, io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read artifact for signing: %w", err)
	}
	if written > limit {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrArtifactTooLarge, written, limit)
	}
	return signManifestDigest(signer, version, artifactName, written, hasher.Sum(nil))
}

func verifyManifestSignature(verifier *keytable.Verifier, manifest *ReleaseManifest) ([]byte, error) {
	if verifier == nil {
		return nil, ErrNilVerifier
	}
	payload, wantDigest, err := canonicalManifestPayload(manifest)
	if err != nil {
		return nil, err
	}
	if manifest.ECDSASigB64 == "" || manifest.MLDSASigB64 == "" {
		return nil, fmt.Errorf("%w: both ECDSA and ML-DSA signatures are required", keytable.ErrInvalidSignature)
	}
	ecdsaSig, err := base64.StdEncoding.DecodeString(manifest.ECDSASigB64)
	if err != nil {
		return nil, fmt.Errorf("%w: decode ecdsa_sig_b64: %v", keytable.ErrInvalidSignature, err)
	}
	mldsaSig, err := base64.StdEncoding.DecodeString(manifest.MLDSASigB64)
	if err != nil {
		return nil, fmt.Errorf("%w: decode mldsa_sig_b64: %v", keytable.ErrInvalidSignature, err)
	}

	if err := verifier.VerifyPayloadV1(OTADomainContext, manifest.KeyID, payload, ecdsaSig, mldsaSig); err != nil {
		return nil, err
	}
	return wantDigest, nil
}

func verifyArtifactDigest(manifest *ReleaseManifest, wantDigest, artifact []byte) error {
	if int64(len(artifact)) > MaxArtifactBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrArtifactTooLarge, len(artifact), MaxArtifactBytes)
	}
	if int64(len(artifact)) != manifest.SizeBytes {
		return fmt.Errorf("%w: got %d bytes, manifest expects %d", ErrSizeMismatch, len(artifact), manifest.SizeBytes)
	}

	gotDigest := sha512.Sum384(artifact)
	if subtle.ConstantTimeCompare(gotDigest[:], wantDigest) != 1 {
		return ErrHashMismatch
	}
	return nil
}

// VerifyReleaseManifest performs fail-closed verification of manifest and
// artifact:
//  1. Enforces CRYPTO_SUITE_VERSION_V1 and strict manifest metadata validation.
//  2. Decodes and verifies BOTH ECDSA-P384-SHA384 and ML-DSA-65 signatures
//     against verifier under OTADomainContext ("rcn-ota-v1").
//  3. Verifies exact artifact byte length and constant-time SHA-384 digest match.
func VerifyReleaseManifest(verifier *keytable.Verifier, manifest *ReleaseManifest, artifact []byte) error {
	wantDigest, err := verifyManifestSignature(verifier, manifest)
	if err != nil {
		return err
	}
	return verifyArtifactDigest(manifest, wantDigest, artifact)
}

func verifyArtifactReaderDigest(manifest *ReleaseManifest, wantDigest []byte, r io.Reader) error {
	if r == nil {
		return fmt.Errorf("%w: artifact reader is nil", ErrInvalidManifest)
	}

	hasher := sha512.New384()
	written, err := io.Copy(hasher, io.LimitReader(r, manifest.SizeBytes+1))
	if err != nil {
		return fmt.Errorf("read artifact for verification: %w", err)
	}
	if written > manifest.SizeBytes {
		return fmt.Errorf("%w: %w: stream exceeded manifest size %d bytes", ErrArtifactTooLarge, ErrSizeMismatch, manifest.SizeBytes)
	}
	if written != manifest.SizeBytes {
		return fmt.Errorf("%w: got %d bytes, manifest expects %d", ErrSizeMismatch, written, manifest.SizeBytes)
	}
	if subtle.ConstantTimeCompare(hasher.Sum(nil), wantDigest) != 1 {
		return ErrHashMismatch
	}
	return nil
}

// VerifyReleaseManifestReader performs fail-closed verification of manifest and
// streams the artifact from r to verify exact byte length (capped at
// manifest.SizeBytes) and constant-time SHA-384 digest match without buffering
// the full artifact in memory.
func VerifyReleaseManifestReader(verifier *keytable.Verifier, manifest *ReleaseManifest, r io.Reader) error {
	wantDigest, err := verifyManifestSignature(verifier, manifest)
	if err != nil {
		return err
	}
	return verifyArtifactReaderDigest(manifest, wantDigest, r)
}

func fetchCapped(ctx context.Context, client *http.Client, targetURL string, maxBytes int64, tooLargeErr error) ([]byte, error) {
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request for %q: %w", targetURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %q: %w", targetURL, err)
	}
	defer func() {
		// Best-effort close on HTTP response body after read/error.
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %q: unexpected HTTP status %d", targetURL, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content length %d > %d", tooLargeErr, resp.ContentLength, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", targetURL, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: response exceeded %d bytes", tooLargeErr, maxBytes)
	}
	return data, nil
}

func fetchCappedToFile(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	maxBytes int64,
	dir string,
) (tmpPath string, written int64, digest []byte, err error) {
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, nil, fmt.Errorf("create request for %q: %w", targetURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, nil, fmt.Errorf("fetch %q: %w", targetURL, err)
	}
	defer func() {
		// Best-effort close on HTTP response body after read/error.
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return "", 0, nil, fmt.Errorf("fetch %q: unexpected HTTP status %d", targetURL, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return "", 0, nil, fmt.Errorf("%w: %w: content length %d > %d", ErrArtifactTooLarge, ErrSizeMismatch, resp.ContentLength, maxBytes)
	}

	if dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", 0, nil, fmt.Errorf("create download directory %q: %w", dir, err)
		}
	}

	tmpFile, err := os.CreateTemp(dir, ".ota-download-*")
	if err != nil {
		return "", 0, nil, fmt.Errorf("create temp download file: %w", err)
	}
	tmpPath = tmpFile.Name()
	cleanupTmp := func() {
		// Best-effort removal of incomplete temp file on failure.
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return "", 0, nil, fmt.Errorf("chmod temp download file: %w", err)
	}

	hasher := sha512.New384()
	buf := make([]byte, otaStreamBufSize)
	written, err = io.CopyBuffer(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxBytes+1), buf)
	if err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return "", 0, nil, fmt.Errorf("stream %q: %w", targetURL, err)
	}
	if written > maxBytes {
		_ = tmpFile.Close()
		cleanupTmp()
		return "", 0, nil, fmt.Errorf("%w: %w: response exceeded %d bytes", ErrArtifactTooLarge, ErrSizeMismatch, maxBytes)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return "", 0, nil, fmt.Errorf("fsync temp download file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return "", 0, nil, fmt.Errorf("close temp download file: %w", err)
	}
	return tmpPath, written, hasher.Sum(nil), nil
}

func verifyDownloadedArtifact(manifest *ReleaseManifest, wantDigest []byte, written int64, gotDigest []byte) error {
	if written > MaxArtifactBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrArtifactTooLarge, written, MaxArtifactBytes)
	}
	if written != manifest.SizeBytes {
		return fmt.Errorf("%w: got %d bytes, manifest expects %d", ErrSizeMismatch, written, manifest.SizeBytes)
	}
	if subtle.ConstantTimeCompare(gotDigest, wantDigest) != 1 {
		return ErrHashMismatch
	}
	return nil
}

func promoteTempToStaged(stagingDir, tmpPath string) (string, error) {
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod temp staged file: %w", err)
	}
	stagedPath := filepath.Join(stagingDir, StagedArtifactFilename)
	if err := os.Rename(tmpPath, stagedPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("rename staged file to %q: %w", stagedPath, err)
	}
	return stagedPath, nil
}

func decodeStrictManifestJSON(raw []byte) (*ReleaseManifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest ReleaseManifest
	if err := dec.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("%w: decode manifest json: %v", ErrInvalidManifest, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing json data", ErrInvalidManifest)
	}
	return &manifest, nil
}

// ParseReleaseManifest strictly decodes and validates a ReleaseManifest JSON
// payload bounded to MaxManifestBytes. It enforces no unknown JSON fields, no
// trailing tokens, CRYPTO_SUITE_VERSION_V1, valid metadata fields, and
// size_bytes <= MaxArtifactBytes. Cryptographic signature verification is
// performed separately via VerifyReleaseManifest or VerifyReleaseManifestReader.
func ParseReleaseManifest(raw []byte) (*ReleaseManifest, error) {
	if int64(len(raw)) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrManifestTooLarge, len(raw), MaxManifestBytes)
	}
	manifest, err := decodeStrictManifestJSON(raw)
	if err != nil {
		return nil, err
	}
	if _, err := validateManifestFields(manifest); err != nil {
		return nil, err
	}
	return manifest, nil
}

// DownloadAndStage downloads the OTA ReleaseManifest (capped at MaxManifestBytes)
// and streams the binary artifact (capped strictly at manifest.SizeBytes) to a
// 0600 temporary file while computing its SHA-384 digest on the fly. After
// verifying the hybrid CRYPTO_SUITE_VERSION_V1 signatures, exact byte length,
// and constant-time SHA-384 digest, it atomically promotes the verified file to
// <stagingDir>/endpoint.staged (chmod 0755 + rename). On any download or
// verification failure, no file remains in stagingDir.
func DownloadAndStage(
	ctx context.Context,
	client *http.Client,
	verifier *keytable.Verifier,
	manifestURL, artifactURL, stagingDir string,
) (*ReleaseManifest, string, error) {
	return downloadAndStageChecked(ctx, client, verifier, manifestURL, artifactURL, stagingDir, "", "")
}

// DownloadAndStageChecked behaves like DownloadAndStage while additionally
// enforcing anti-rollback checks against currentVersion (when non-empty) and
// expectedArtifactName matching (when non-empty) before downloading the artifact.
func DownloadAndStageChecked(
	ctx context.Context,
	client *http.Client,
	verifier *keytable.Verifier,
	manifestURL, artifactURL, stagingDir, currentVersion, expectedArtifactName string,
) (*ReleaseManifest, string, error) {
	return downloadAndStageChecked(ctx, client, verifier, manifestURL, artifactURL, stagingDir, currentVersion, expectedArtifactName)
}

func downloadAndStageChecked(
	ctx context.Context,
	client *http.Client,
	verifier *keytable.Verifier,
	manifestURL, artifactURL, stagingDir, currentVersion, expectedArtifactName string,
) (*ReleaseManifest, string, error) {
	if verifier == nil {
		return nil, "", ErrNilVerifier
	}
	if manifestURL == "" || artifactURL == "" || stagingDir == "" {
		return nil, "", fmt.Errorf("%w: manifestURL, artifactURL, and stagingDir are required", ErrInvalidManifest)
	}
	if err := validateDownloadURL(manifestURL, manifestURL); err != nil {
		return nil, "", err
	}
	if err := validateDownloadURL(manifestURL, artifactURL); err != nil {
		return nil, "", err
	}
	metaClient, artifactClient := updaterClients(client, manifestURL)
	defer metaClient.CloseIdleConnections()
	defer artifactClient.CloseIdleConnections()

	rawManifest, err := fetchCapped(ctx, metaClient, manifestURL, MaxManifestBytes, ErrManifestTooLarge)
	if err != nil {
		return nil, "", err
	}
	manifest, err := ParseReleaseManifest(rawManifest)
	if err != nil {
		return nil, "", err
	}
	// Verify hybrid ECDSA-P384 + ML-DSA-65 signature BEFORE downloading the
	// potentially large release artifact.
	wantDigest, err := verifyManifestSignature(verifier, manifest)
	if err != nil {
		return nil, "", err
	}

	if currentVersion != "" {
		upToDate, verErr := checkReleaseVersion(manifest.Version, currentVersion, "current")
		if verErr != nil {
			return nil, "", verErr
		}
		if upToDate {
			return manifest, "", nil
		}
	}
	if expectedArtifactName != "" && manifest.ArtifactName != expectedArtifactName {
		return nil, "", fmt.Errorf("%w: manifest specifies %q, expected %q", ErrArtifactNameMismatch, manifest.ArtifactName, expectedArtifactName)
	}

	tmpPath, written, gotDigest, err := fetchCappedToFile(ctx, artifactClient, artifactURL, manifest.SizeBytes, stagingDir)
	if err != nil {
		return nil, "", err
	}
	if err := verifyDownloadedArtifact(manifest, wantDigest, written, gotDigest); err != nil {
		_ = os.Remove(tmpPath)
		return nil, "", err
	}

	stagedPath, err := promoteTempToStaged(stagingDir, tmpPath)
	if err != nil {
		return nil, "", err
	}
	return manifest, stagedPath, nil
}
