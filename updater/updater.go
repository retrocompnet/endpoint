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

// Package updater periodically checks for new rcn-os releases.
package updater

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"
)

const (
	httpClientTimeout = 30 * time.Second
	pollInterval      = time.Hour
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

var (
	Flag_UpdateUrl = flag.String("update-url", "https://api.github.com/repos/retrocompnet/rcn-os/releases/latest", "The URL to query for operating system updates")
)

func checkOnce(client *http.Client, url string) (GithubReleaseResult, error) {
	resp, err := client.Get(url)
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
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return GithubReleaseResult{}, fmt.Errorf("decode release body: %w", err)
	}

	return release, nil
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
