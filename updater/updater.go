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

// Package updater periodically checks for new rcn-os releases and verifies
// CRYPTO_SUITE_VERSION_V1 signed OTA artifacts before staging them atomically.
package updater

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"retrocomp.network/pkg/keytable"
)

const (
	httpClientTimeout     = 30 * time.Second
	artifactClientTimeout = 10 * time.Minute
	pollInterval          = time.Hour
	maxReleaseMetaSize    = 1 << 20 // 1 MiB cap for GitHub release API responses
	defaultManifestName   = "release-manifest.json"
)

// GithubAsset represents a downloadable release asset returned by the GitHub API.
type GithubAsset struct {
	Url                string `json:"url"`
	Id                 int    `json:"id"`
	Name               string `json:"name"`
	Label              string `json:"label"`
	Digest             string `json:"digest"`
	BrowserDownloadUrl string `json:"browser_download_url"`
}

// GithubReleaseResult represents the subset of GitHub's latest-release response
// inspected by the updater.
type GithubReleaseResult struct {
	Url       string        `json:"url"`
	AssetsUrl string        `json:"assets_url"`
	Id        int           `json:"id"`
	TagName   string        `json:"tag_name"`
	Name      string        `json:"name"`
	Assets    []GithubAsset `json:"assets"`
}

// Config configures a signed OTA polling updater loop.
type Config struct {
	ReleaseURL     string
	ManifestName   string
	ArtifactName   string
	CurrentVersion string
	StagingDir     string
	Verifier       *keytable.Verifier
	Client         *http.Client
	PollInterval   time.Duration
	OnStaged       func(manifest *ReleaseManifest, stagedPath string)

	// AutoApply switches Run from staging-only mode to live signed A/B
	// rootfs flashing via CheckAndApplyABRelease.
	AutoApply bool
	ABFlash   ABFlashConfig
	// ResolveABFlash optionally resolves ABFlashConfig dynamically (for
	// example, from /proc/cmdline) before downloading an update artifact.
	ResolveABFlash func() (ABFlashConfig, error)
	// OnApplied is called after CheckAndApplyABRelease successfully flashes
	// the inactive slot, verifies read-back SHA-384, and flips uboot.dat.
	OnApplied func(version string)
}

var (
	// ErrVersionRollback is returned when a signed release manifest advertises
	// a semantic version strictly older than the currently running or already
	// applied version.
	ErrVersionRollback = errors.New("updater: release version is older than current version")

	Flag_UpdateUrl = flag.String("update-url", "https://api.github.com/repos/retrocompnet/rcn-os/releases/latest", "The URL to query for operating system updates")
)

type parsedSemver struct {
	major      uint64
	minor      uint64
	patch      uint64
	prerelease []string
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidSemverIdent(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		if !isDigit && !isUpper && !isLower && c != '-' {
			return false
		}
	}
	return true
}

func parseCoreUint(s string) (uint64, bool) {
	if !isAllDigits(s) || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimPrefix(raw, "v")
	if s == "" {
		return parsedSemver{}, false
	}

	// Optional +build metadata (validated syntactically, ignored for precedence).
	if coreAndPre, build, hasBuild := strings.Cut(s, "+"); hasBuild {
		if build == "" {
			return parsedSemver{}, false
		}
		for _, part := range strings.Split(build, ".") {
			if !isValidSemverIdent(part) {
				return parsedSemver{}, false
			}
		}
		s = coreAndPre
	}

	var preParts []string
	if core, pre, hasPre := strings.Cut(s, "-"); hasPre {
		if pre == "" {
			return parsedSemver{}, false
		}
		parts := strings.Split(pre, ".")
		for _, part := range parts {
			if !isValidSemverIdent(part) {
				return parsedSemver{}, false
			}
			if isAllDigits(part) && len(part) > 1 && part[0] == '0' {
				return parsedSemver{}, false
			}
		}
		preParts = parts
		s = core
	}

	coreParts := strings.Split(s, ".")
	if len(coreParts) != 3 {
		return parsedSemver{}, false
	}
	major, ok := parseCoreUint(coreParts[0])
	if !ok {
		return parsedSemver{}, false
	}
	minor, ok := parseCoreUint(coreParts[1])
	if !ok {
		return parsedSemver{}, false
	}
	patch, ok := parseCoreUint(coreParts[2])
	if !ok {
		return parsedSemver{}, false
	}
	return parsedSemver{
		major:      major,
		minor:      minor,
		patch:      patch,
		prerelease: preParts,
	}, true
}

func compareNumericStrings(a, b string) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// compareVersions parses manifestVersion and currentVersion according to
// SemVer 2.0.0 (allowing an optional leading "v") and returns (-1, true) when
// manifestVersion < currentVersion, (0, true) when equal, or (1, true) when
// manifestVersion > currentVersion. If either string is not valid semver, it
// returns (0, false).
func compareVersions(manifestVersion, currentVersion string) (int, bool) {
	a, okA := parseSemver(manifestVersion)
	b, okB := parseSemver(currentVersion)
	if !okA || !okB {
		return 0, false
	}
	if c := cmp.Compare(a.major, b.major); c != 0 {
		return c, true
	}
	if c := cmp.Compare(a.minor, b.minor); c != 0 {
		return c, true
	}
	if c := cmp.Compare(a.patch, b.patch); c != 0 {
		return c, true
	}
	if len(a.prerelease) == 0 && len(b.prerelease) == 0 {
		return 0, true
	}
	if len(a.prerelease) == 0 {
		return 1, true
	}
	if len(b.prerelease) == 0 {
		return -1, true
	}
	minLen := min(len(a.prerelease), len(b.prerelease))
	for i := range minLen {
		ai, bi := a.prerelease[i], b.prerelease[i]
		aNum, bNum := isAllDigits(ai), isAllDigits(bi)
		switch {
		case aNum && bNum:
			if c := compareNumericStrings(ai, bi); c != 0 {
				return c, true
			}
		case aNum && !bNum:
			return -1, true
		case !aNum && bNum:
			return 1, true
		default:
			if c := strings.Compare(ai, bi); c != 0 {
				return c, true
			}
		}
	}
	return cmp.Compare(len(a.prerelease), len(b.prerelease)), true
}

func checkReleaseVersion(manifestVersion, baselineVersion, label string) (upToDate bool, err error) {
	if strings.TrimSpace(manifestVersion) == "" {
		return false, fmt.Errorf("%w: empty manifest version", ErrInvalidManifest)
	}
	if baselineVersion == "" {
		return false, nil
	}
	if c, ok := compareVersions(manifestVersion, baselineVersion); ok {
		if c < 0 {
			return false, fmt.Errorf("%w: manifest %q < %s %q", ErrVersionRollback, manifestVersion, label, baselineVersion)
		}
		if c == 0 {
			return true, nil
		}
		return false, nil
	}
	if _, baselineSemver := parseSemver(baselineVersion); baselineSemver {
		return false, fmt.Errorf("%w: non-semver %q cannot replace semver %q", ErrVersionRollback, manifestVersion, baselineVersion)
	}
	return manifestVersion == baselineVersion, nil
}

func checkOnce(client *http.Client, url string) (GithubReleaseResult, error) {
	return checkOnceContext(context.Background(), client, url)
}

func checkOnceContext(ctx context.Context, client *http.Client, url string) (GithubReleaseResult, error) {
	if err := validateDownloadURL(url, url); err != nil {
		return GithubReleaseResult{}, err
	}
	safeClient := newSafeHTTPClient(client, url, httpClientTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return GithubReleaseResult{}, fmt.Errorf("create release request: %w", err)
	}
	resp, err := safeClient.Do(req)
	if err != nil {
		return GithubReleaseResult{}, fmt.Errorf("fetch latest release: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Printf("Failed to close release response body: %v", closeErr)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return GithubReleaseResult{}, fmt.Errorf("unexpected status %d from %s", resp.StatusCode, url)
	}

	var release GithubReleaseResult
	limited := io.LimitReader(resp.Body, maxReleaseMetaSize)
	if err := json.NewDecoder(limited).Decode(&release); err != nil {
		return GithubReleaseResult{}, fmt.Errorf("decode release body: %w", err)
	}

	return release, nil
}

type resolvedRelease struct {
	manifest    *ReleaseManifest
	wantDigest  []byte
	artifactURL string
	upToDate    bool
}

func updaterClients(configured *http.Client, baseURL string) (metaClient, artifactClient *http.Client) {
	return newSafeHTTPClient(configured, baseURL, httpClientTimeout), newSafeHTTPClient(configured, baseURL, artifactClientTimeout)
}

// resolveRelease fetches release metadata from cfg.ReleaseURL, locates and
// downloads release-manifest.json FIRST, strictly parses and cryptographically
// verifies its CRYPTO_SUITE_VERSION_V1 signature, checks whether the signed
// manifest.Version is already running/applied, validates cfg.ArtifactName (when
// set), and looks up the exact asset matching manifest.ArtifactName.
func resolveRelease(ctx context.Context, client *http.Client, cfg Config, skipVersion string) (*resolvedRelease, error) {
	if cfg.Verifier == nil {
		return nil, ErrNilVerifier
	}
	if cfg.ReleaseURL == "" {
		return nil, fmt.Errorf("%w: release URL is required", ErrInvalidManifest)
	}
	if cfg.AutoApply && strings.TrimSpace(cfg.CurrentVersion) == "" {
		return nil, fmt.Errorf("%w: CurrentVersion is required when AutoApply is enabled", ErrVersionRollback)
	}
	if err := validateDownloadURL(cfg.ReleaseURL, cfg.ReleaseURL); err != nil {
		return nil, err
	}

	release, err := checkOnceContext(ctx, client, cfg.ReleaseURL)
	if err != nil {
		return nil, err
	}

	manifestName := cfg.ManifestName
	if manifestName == "" {
		manifestName = defaultManifestName
	}

	var manifestURL string
	for _, a := range release.Assets {
		if a.Name == manifestName {
			manifestURL = a.BrowserDownloadUrl
			break
		}
	}
	if manifestURL == "" {
		return nil, fmt.Errorf("%w: release %q missing manifest asset %q", ErrInvalidManifest, release.TagName, manifestName)
	}
	if err := validateDownloadURL(cfg.ReleaseURL, manifestURL); err != nil {
		return nil, err
	}

	rawManifest, err := fetchCapped(ctx, client, manifestURL, MaxManifestBytes, ErrManifestTooLarge)
	if err != nil {
		return nil, err
	}
	manifest, err := ParseReleaseManifest(rawManifest)
	if err != nil {
		return nil, err
	}

	// Authenticate manifest metadata (including Version and ArtifactName) under
	// CRYPTO_SUITE_VERSION_V1 before trusting it for skip or asset selection.
	wantDigest, err := verifyManifestSignature(cfg.Verifier, manifest)
	if err != nil {
		return nil, err
	}

	for _, check := range []struct {
		baseline string
		label    string
	}{
		{baseline: cfg.CurrentVersion, label: "current"},
		{baseline: skipVersion, label: "applied"},
	} {
		upToDate, verErr := checkReleaseVersion(manifest.Version, check.baseline, check.label)
		if verErr != nil {
			return nil, verErr
		}
		if upToDate {
			return &resolvedRelease{
				manifest: manifest,
				upToDate: true,
			}, nil
		}
	}

	if cfg.ArtifactName != "" && manifest.ArtifactName != cfg.ArtifactName {
		return nil, fmt.Errorf("%w: manifest specifies %q, expected %q", ErrArtifactNameMismatch, manifest.ArtifactName, cfg.ArtifactName)
	}

	var artifactURL string
	for _, a := range release.Assets {
		if a.Name == manifest.ArtifactName {
			artifactURL = a.BrowserDownloadUrl
			break
		}
	}
	if artifactURL == "" {
		return nil, fmt.Errorf("%w: release %q missing artifact asset %q", ErrInvalidManifest, release.TagName, manifest.ArtifactName)
	}
	if err := validateDownloadURL(cfg.ReleaseURL, artifactURL); err != nil {
		return nil, err
	}

	return &resolvedRelease{
		manifest:    manifest,
		wantDigest:  wantDigest,
		artifactURL: artifactURL,
	}, nil
}

// CheckAndStageRelease queries cfg.ReleaseURL, strictly parses and verifies
// release-manifest.json FIRST, skips downloading when manifest.Version already
// matches cfg.CurrentVersion (returning manifest, "", nil), selects the exact
// asset matching manifest.ArtifactName, streams it to disk capped at
// manifest.SizeBytes while verifying its SHA-384 digest and size, and stages it
// atomically to <cfg.StagingDir>/endpoint.staged.
func CheckAndStageRelease(ctx context.Context, cfg Config) (*ReleaseManifest, string, error) {
	return checkAndStageRelease(ctx, cfg, "")
}

func checkAndStageRelease(ctx context.Context, cfg Config, lastStagedVersion string) (*ReleaseManifest, string, error) {
	if cfg.Verifier == nil {
		return nil, "", ErrNilVerifier
	}
	if cfg.ReleaseURL == "" || cfg.StagingDir == "" {
		return nil, "", fmt.Errorf("%w: release URL and staging directory are required", ErrInvalidManifest)
	}
	metaClient, artifactClient := updaterClients(cfg.Client, cfg.ReleaseURL)

	resolved, err := resolveRelease(ctx, metaClient, cfg, lastStagedVersion)
	if err != nil {
		return nil, "", err
	}
	if resolved.upToDate {
		return resolved.manifest, "", nil
	}

	tmpPath, written, gotDigest, err := fetchCappedToFile(ctx, artifactClient, resolved.artifactURL, resolved.manifest.SizeBytes, cfg.StagingDir)
	if err != nil {
		return nil, "", err
	}
	if err := verifyDownloadedArtifact(resolved.manifest, resolved.wantDigest, written, gotDigest); err != nil {
		_ = os.Remove(tmpPath)
		return nil, "", err
	}

	stagedPath, err := promoteTempToStaged(cfg.StagingDir, tmpPath)
	if err != nil {
		return nil, "", err
	}
	if cfg.OnStaged != nil {
		cfg.OnStaged(resolved.manifest, stagedPath)
	}
	return resolved.manifest, stagedPath, nil
}

// CheckAndApplyABRelease queries cfg.ReleaseURL, strictly parses and verifies
// release-manifest.json under CRYPTO_SUITE_VERSION_V1, skips download/flash if
// manifest.Version matches cfg.CurrentVersion or lastAppliedVersion, verifies
// uboot.dat confirms BootCounter == 0 && ActiveSlot == abCfg.ActiveSlot BEFORE
// downloading, streams the manifest-selected gzipped rootfs image to a 0600
// temp file capped at manifest.SizeBytes, and flashes the inactive A/B
// partition via ApplySignedABUpdateFromFile (including single-FD read-back
// SHA-384 verification and atomic uboot.dat switch).
//
// When already up to date, it returns (manifest, 0, false, nil) without
// downloading the artifact or touching any slot or uboot.dat.
// When an update is applied, it returns (manifest, targetSlot, true, nil) and
// invokes cfg.OnApplied(manifest.Version) if configured.
func CheckAndApplyABRelease(
	ctx context.Context,
	cfg Config,
	lastAppliedVersion string,
) (*ReleaseManifest, Slot, bool, error) {
	if cfg.Verifier == nil {
		return nil, 0, false, ErrNilVerifier
	}
	if cfg.ReleaseURL == "" {
		return nil, 0, false, fmt.Errorf("%w: release URL is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(cfg.StagingDir) == "" {
		return nil, 0, false, fmt.Errorf("%w: staging directory is required for A/B auto-apply", ErrInvalidManifest)
	}
	if strings.TrimSpace(cfg.CurrentVersion) == "" {
		return nil, 0, false, fmt.Errorf("%w: CurrentVersion is required for A/B auto-apply", ErrVersionRollback)
	}
	metaClient, artifactClient := updaterClients(cfg.Client, cfg.ReleaseURL)

	resolved, err := resolveRelease(ctx, metaClient, cfg, lastAppliedVersion)
	if err != nil {
		return nil, 0, false, err
	}
	if resolved.upToDate {
		return resolved.manifest, 0, false, nil
	}

	abCfg := cfg.ABFlash
	if cfg.ResolveABFlash != nil {
		abCfg, err = cfg.ResolveABFlash()
		if err != nil {
			return nil, 0, false, fmt.Errorf("resolve A/B flash config: %w", err)
		}
	}
	if abCfg.Verifier == nil {
		abCfg.Verifier = cfg.Verifier
	}
	if err := validateABFlashConfig(abCfg); err != nil {
		return nil, 0, false, err
	}

	// Confirm the running boot is verified (BootCounter == 0 && ActiveSlot ==
	// abCfg.ActiveSlot) BEFORE downloading a potentially large rootfs artifact.
	ubootMu.Lock()
	preState, ubootErr := ReadUbootDat(abCfg.UbootDatPath)
	ubootMu.Unlock()
	if ubootErr != nil {
		return nil, 0, false, fmt.Errorf("%w: %w", ErrUnconfirmedBoot, ubootErr)
	}
	if preState.BootCounter != 0 || preState.ActiveSlot != abCfg.ActiveSlot {
		return nil, 0, false, fmt.Errorf("%w: uboot.dat has active_slot=%s boot_counter=%d, running slot=%s",
			ErrUnconfirmedBoot, preState.ActiveSlot, preState.BootCounter, abCfg.ActiveSlot)
	}

	tmpPath, written, gotDigest, err := fetchCappedToFile(ctx, artifactClient, resolved.artifactURL, resolved.manifest.SizeBytes, cfg.StagingDir)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() {
		// Best-effort removal of downloaded temp artifact after flash/error.
		_ = os.Remove(tmpPath)
	}()

	if err := verifyDownloadedArtifact(resolved.manifest, resolved.wantDigest, written, gotDigest); err != nil {
		return nil, 0, false, err
	}

	targetSlot, err := ApplySignedABUpdateFromFile(ctx, abCfg, resolved.manifest, tmpPath)
	if err != nil {
		return nil, 0, false, err
	}
	if cfg.OnApplied != nil {
		cfg.OnApplied(resolved.manifest.Version)
	}
	return resolved.manifest, targetSlot, true, nil
}

// Run polls cfg.ReleaseURL on cfg.PollInterval until ctx is canceled. When
// cfg.AutoApply is true, it verifies and flashes updates to the inactive A/B
// slot via CheckAndApplyABRelease; otherwise it verifies and atomically stages
// signed OTA releases via CheckAndStageRelease.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Verifier == nil {
		return ErrNilVerifier
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = pollInterval
	}

	var (
		lastAppliedVersion string
		lastStagedVersion  string
	)
	runOnce := func() {
		if ctx.Err() != nil {
			return
		}
		if cfg.AutoApply {
			manifest, targetSlot, applied, err := CheckAndApplyABRelease(ctx, cfg, lastAppliedVersion)
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					log.Printf("OTA A/B check failed: %v", err)
				}
				return
			}
			if applied && manifest != nil {
				lastAppliedVersion = manifest.Version
				log.Printf("OTA A/B update applied: version=%s target_slot=%s", manifest.Version, targetSlot)
			}
			return
		}

		manifest, stagedPath, err := checkAndStageRelease(ctx, cfg, lastStagedVersion)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Printf("OTA check failed: %v", err)
			}
			return
		}
		if stagedPath != "" && manifest != nil {
			lastStagedVersion = manifest.Version
			log.Printf("OTA update verified and staged: version=%s path=%s", manifest.Version, stagedPath)
		}
	}

	runOnce()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			runOnce()
		}
	}
}

// Updater polls Flag_UpdateUrl hourly for the latest OS release, logging
// transient errors and continuing to poll rather than terminating.
//
// Deprecated: Use Run with a pinned CRYPTO_SUITE_VERSION_V1 Verifier instead.
func Updater() {
	client := newSafeHTTPClient(nil, *Flag_UpdateUrl, httpClientTimeout)

	for {
		release, err := checkOnce(client, *Flag_UpdateUrl)
		if err != nil {
			log.Printf("Failed to check for latest release: %v", err)
		} else if len(release.Assets) == 0 {
			log.Printf("Latest release: %s (no assets)", release.Name)
		} else {
			log.Printf("Latest release: %s [%s]", release.Name, release.Assets[0].BrowserDownloadUrl)
		}

		time.Sleep(pollInterval)
	}
}
