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
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"retrocomp.network/pkg/keytable"
)

const (
	httpClientTimeout  = 30 * time.Second
	pollInterval       = time.Hour
	maxReleaseMetaSize = 1 << 20 // 1 MiB cap for GitHub release API responses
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
	ReleaseURL   string
	ManifestName string
	ArtifactName string
	StagingDir   string
	Verifier     *keytable.Verifier
	Client       *http.Client
	PollInterval time.Duration
	OnStaged     func(manifest *ReleaseManifest, stagedPath string)
}

var (
	Flag_UpdateUrl = flag.String("update-url", "https://api.github.com/repos/retrocompnet/rcn-os/releases/latest", "The URL to query for operating system updates")
)

func checkOnce(client *http.Client, url string) (GithubReleaseResult, error) {
	return checkOnceContext(context.Background(), client, url)
}

func checkOnceContext(ctx context.Context, client *http.Client, url string) (GithubReleaseResult, error) {
	if client == nil {
		client = &http.Client{Timeout: httpClientTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return GithubReleaseResult{}, fmt.Errorf("create release request: %w", err)
	}
	resp, err := client.Do(req)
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

// CheckAndStageRelease queries cfg.ReleaseURL, locates the signed manifest and
// binary artifact assets, and verifies and stages the artifact atomically via
// DownloadAndStage.
func CheckAndStageRelease(ctx context.Context, cfg Config) (*ReleaseManifest, string, error) {
	if cfg.Verifier == nil {
		return nil, "", ErrNilVerifier
	}
	if cfg.ReleaseURL == "" || cfg.StagingDir == "" {
		return nil, "", fmt.Errorf("%w: release URL and staging directory are required", ErrInvalidManifest)
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: httpClientTimeout}
	}

	release, err := checkOnceContext(ctx, client, cfg.ReleaseURL)
	if err != nil {
		return nil, "", err
	}

	manifestName := cfg.ManifestName
	if manifestName == "" {
		manifestName = "release-manifest.json"
	}

	var manifestURL, artifactURL string
	for _, a := range release.Assets {
		switch {
		case a.Name == manifestName:
			manifestURL = a.BrowserDownloadUrl
		case cfg.ArtifactName != "" && a.Name == cfg.ArtifactName:
			artifactURL = a.BrowserDownloadUrl
		case cfg.ArtifactName == "" && artifactURL == "" && a.Name != manifestName && !strings.HasSuffix(a.Name, ".json"):
			artifactURL = a.BrowserDownloadUrl
		}
	}
	if manifestURL == "" {
		return nil, "", fmt.Errorf("%w: release %q missing manifest asset %q", ErrInvalidManifest, release.TagName, manifestName)
	}
	if artifactURL == "" {
		return nil, "", fmt.Errorf("%w: release %q missing artifact asset", ErrInvalidManifest, release.TagName)
	}

	manifest, stagedPath, err := DownloadAndStage(ctx, client, cfg.Verifier, manifestURL, artifactURL, cfg.StagingDir)
	if err != nil {
		return nil, "", err
	}
	if cfg.OnStaged != nil {
		cfg.OnStaged(manifest, stagedPath)
	}
	return manifest, stagedPath, nil
}

// Run polls cfg.ReleaseURL on cfg.PollInterval until ctx is canceled, verifying
// and atomically staging signed OTA releases via CheckAndStageRelease.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Verifier == nil {
		return ErrNilVerifier
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = pollInterval
	}

	if _, _, err := CheckAndStageRelease(ctx, cfg); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("OTA check failed: %v", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, _, err := CheckAndStageRelease(ctx, cfg); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("OTA check failed: %v", err)
			}
		}
	}
}

// Updater polls Flag_UpdateUrl hourly for the latest OS release, logging
// transient errors and continuing to poll rather than terminating.
func Updater() {
	client := &http.Client{Timeout: httpClientTimeout}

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
