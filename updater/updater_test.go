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
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
)

func genSeed(t *testing.T) uint64 {
	t.Helper()
	var seed uint64
	if raw := os.Getenv("RCN_GEN_SEED"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 0, 64)
		if err != nil {
			t.Fatalf("parse RCN_GEN_SEED=%q: %v", raw, err)
		}
		seed = parsed
	} else {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("generative seed=%d (reproduce with RCN_GEN_SEED=%d)", seed, seed)
	return seed
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("os.ReadDir(%q) error: %v", dir, err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("stagingDir %q must remain empty on verification failure, found %v", dir, names)
	}
}

func TestCheckOnce(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		body       string
		wantName   string
		wantAssets int
		wantErr    bool
	}{
		{
			name:       "release_with_asset",
			statusCode: http.StatusOK,
			body:       `{"name":"v0.1.0","tag_name":"v0.1.0","assets":[{"name":"rcn-os.img","browser_download_url":"https://example.invalid/rcn-os.img"}]}`,
			wantName:   "v0.1.0",
			wantAssets: 1,
		},
		{
			name:       "release_with_empty_assets",
			statusCode: http.StatusOK,
			body:       `{"name":"v0.1.0-empty","tag_name":"v0.1.0","assets":[]}`,
			wantName:   "v0.1.0-empty",
			wantAssets: 0,
		},
		{
			name:       "non_200_status",
			statusCode: http.StatusServiceUnavailable,
			body:       `{"message":"rate limited"}`,
			wantErr:    true,
		},
		{
			name:       "invalid_json",
			statusCode: http.StatusOK,
			body:       `{not valid json`,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body)) // Test fixture response writer.
			}))
			defer srv.Close()

			client := &http.Client{Timeout: 5 * time.Second}
			got, err := checkOnce(client, srv.URL)
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkOnce(%q) error = %v, wantErr %v", srv.URL, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got.Name != tt.wantName {
				t.Errorf("checkOnce(%q).Name = %q, want %q", srv.URL, got.Name, tt.wantName)
			}
			if len(got.Assets) != tt.wantAssets {
				t.Errorf("len(checkOnce(%q).Assets) = %d, want %d", srv.URL, len(got.Assets), tt.wantAssets)
			}
		})
	}
}

func TestDownloadAndStage_ValidAndAttackRejections(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("ota-authority-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	rogueSigner, err := keytable.GenerateSignerV1("ota-rogue-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1(rogue) error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}

	artifact := []byte("#!/bin/sh\necho rcn-endpoint-v1.2.3\n")
	validManifest, err := SignReleaseManifest(signer, "v1.2.3", "endpoint-linux-arm64", artifact)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	validManifestJSON, err := json.Marshal(validManifest)
	if err != nil {
		t.Fatalf("json.Marshal(manifest) error: %v", err)
	}

	t.Run("valid_signed_manifest_stages_atomically", func(t *testing.T) {
		t.Parallel()

		mux := http.NewServeMux()
		mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(validManifestJSON) // Test fixture response writer.
		})
		mux.HandleFunc("/endpoint.bin", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(artifact) // Test fixture response writer.
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		stagingDir := filepath.Join(t.TempDir(), "staging")
		gotManifest, stagedPath, err := DownloadAndStage(
			t.Context(),
			srv.Client(),
			verifier,
			srv.URL+"/manifest.json",
			srv.URL+"/endpoint.bin",
			stagingDir,
		)
		if err != nil {
			t.Fatalf("DownloadAndStage(valid) unexpected error: %v", err)
		}

		wantPath := filepath.Join(stagingDir, StagedArtifactFilename)
		if stagedPath != wantPath {
			t.Errorf("stagedPath = %q, want %q", stagedPath, wantPath)
		}
		if gotManifest.Version != "v1.2.3" || gotManifest.ArtifactName != "endpoint-linux-arm64" {
			t.Errorf("gotManifest = %+v, want v1.2.3 / endpoint-linux-arm64", gotManifest)
		}

		stagedBytes, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatalf("ReadFile(%q) error: %v", stagedPath, err)
		}
		if !bytes.Equal(stagedBytes, artifact) {
			t.Errorf("staged artifact bytes mismatch: got %q, want %q", stagedBytes, artifact)
		}
		info, err := os.Stat(stagedPath)
		if err != nil {
			t.Fatalf("Stat(%q) error: %v", stagedPath, err)
		}
		if perm := info.Mode().Perm(); perm != 0o755 {
			t.Errorf("staged file mode = %o, want 0755", perm)
		}

		// Verify CheckAndStageRelease integrates cleanly with GitHub-style release metadata.
		var releaseSrv *httptest.Server
		releaseMux := http.NewServeMux()
		releaseMux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			resp := GithubReleaseResult{
				Name:    "v1.2.3",
				TagName: "v1.2.3",
				Assets: []GithubAsset{
					{Name: "release-manifest.json", BrowserDownloadUrl: releaseSrv.URL + "/manifest.json"},
					{Name: "endpoint-linux-arm64", BrowserDownloadUrl: releaseSrv.URL + "/endpoint.bin"},
				},
			}
			_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
		})
		releaseMux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(validManifestJSON) // Test fixture response writer.
		})
		releaseMux.HandleFunc("/endpoint.bin", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(artifact) // Test fixture response writer.
		})
		releaseSrv = httptest.NewServer(releaseMux)
		defer releaseSrv.Close()

		relStaging := filepath.Join(t.TempDir(), "rel-staging")
		var onStagedCalled bool
		_, relPath, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL:   releaseSrv.URL + "/releases/latest",
			ArtifactName: "endpoint-linux-arm64",
			StagingDir:   relStaging,
			Verifier:     verifier,
			Client:       releaseSrv.Client(),
			OnStaged: func(m *ReleaseManifest, path string) {
				onStagedCalled = (m.Version == "v1.2.3" && path == filepath.Join(relStaging, StagedArtifactFilename))
			},
		})
		if err != nil {
			t.Fatalf("CheckAndStageRelease() error: %v", err)
		}
		if !onStagedCalled || relPath != filepath.Join(relStaging, StagedArtifactFilename) {
			t.Errorf("CheckAndStageRelease() = (called=%v, path=%q)", onStagedCalled, relPath)
		}
	})

	// Build a cross-domain manifest signed under KeyTable's V1DomainContext ("rcn-keytable-v1").
	crossDomainManifest := *validManifest
	crossPayload, _, err := canonicalManifestPayload(&crossDomainManifest)
	if err != nil {
		t.Fatalf("canonicalManifestPayload() error: %v", err)
	}
	ktECDSA, ktMLDSA, err := signer.SignPayloadV1(keytable.V1DomainContext, crossPayload)
	if err != nil {
		t.Fatalf("SignPayloadV1(keytable domain) error: %v", err)
	}
	crossDomainManifest.ECDSASigB64 = base64.StdEncoding.EncodeToString(ktECDSA)
	crossDomainManifest.MLDSASigB64 = base64.StdEncoding.EncodeToString(ktMLDSA)

	rogueManifest, err := SignReleaseManifest(rogueSigner, "v1.2.3", "endpoint-linux-arm64", artifact)
	if err != nil {
		t.Fatalf("SignReleaseManifest(rogue) error: %v", err)
	}

	attackCases := []struct {
		name           string
		mutateManifest func(m ReleaseManifest) ReleaseManifest
		mutateArtifact func(a []byte) []byte
		wantErr        error
	}{
		{
			name:           "tampered_artifact_same_size",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest { return m },
			mutateArtifact: func(a []byte) []byte {
				cp := append([]byte(nil), a...)
				cp[len(cp)-1] ^= 0x01
				return cp
			},
			wantErr: ErrHashMismatch,
		},
		{
			name:           "tampered_artifact_different_size",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest { return m },
			mutateArtifact: func(a []byte) []byte { return append(append([]byte(nil), a...), '!') },
			wantErr:        ErrSizeMismatch,
		},
		{
			name: "tampered_manifest_version",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest {
				m.Version = "v9.9.9"
				return m
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrInvalidSignature,
		},
		{
			name: "tampered_manifest_artifact_name",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest {
				m.ArtifactName = "endpoint-evil"
				return m
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrInvalidSignature,
		},
		{
			name: "stripped_ecdsa_signature",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest {
				m.ECDSASigB64 = ""
				return m
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrInvalidSignature,
		},
		{
			name: "stripped_mldsa_signature",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest {
				m.MLDSASigB64 = ""
				return m
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrInvalidSignature,
		},
		{
			name: "cross_domain_keytable_signature",
			mutateManifest: func(ReleaseManifest) ReleaseManifest {
				return crossDomainManifest
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrInvalidSignature,
		},
		{
			name: "wrong_suite_version",
			mutateManifest: func(m ReleaseManifest) ReleaseManifest {
				m.SuiteVersion = int32(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_UNSPECIFIED)
				return m
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        ErrInvalidSuiteVersion,
		},
		{
			name: "unknown_key_id",
			mutateManifest: func(ReleaseManifest) ReleaseManifest {
				return *rogueManifest
			},
			mutateArtifact: func(a []byte) []byte { return a },
			wantErr:        keytable.ErrUnknownKeyID,
		},
	}

	for _, tc := range attackCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()

			badManifest := tc.mutateManifest(*validManifest)
			badManifestJSON, err := json.Marshal(&badManifest)
			if err != nil {
				t.Fatalf("json.Marshal(badManifest) error: %v", err)
			}
			servedArtifact := tc.mutateArtifact(artifact)

			mux := http.NewServeMux()
			mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(badManifestJSON) // Test fixture response writer.
			})
			mux.HandleFunc("/endpoint.bin", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(servedArtifact) // Test fixture response writer.
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			stagingDir := filepath.Join(t.TempDir(), "staging")
			_, _, err = DownloadAndStage(
				t.Context(),
				srv.Client(),
				verifier,
				srv.URL+"/manifest.json",
				srv.URL+"/endpoint.bin",
				stagingDir,
			)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("DownloadAndStage(%s) error = %v, want %v", tc.name, err, tc.wantErr)
			}
			assertEmptyDir(t, stagingDir)
		})
	}

	t.Run("reject_oversize_artifact_zero_files_written", func(t *testing.T) {
		t.Parallel()

		chunk := make([]byte, 64<<10)
		mux := http.NewServeMux()
		mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(validManifestJSON) // Test fixture response writer.
		})
		mux.HandleFunc("/oversize.bin", func(w http.ResponseWriter, r *http.Request) {
			// Stream MaxArtifactBytes + 64 KiB without Content-Length so io.LimitReader enforces the cap.
			flusher, _ := w.(http.Flusher)
			total := int64(0)
			for total <= MaxArtifactBytes {
				n, writeErr := w.Write(chunk)
				if writeErr != nil {
					return
				}
				total += int64(n)
				if flusher != nil && total == int64(len(chunk)) {
					flusher.Flush()
				}
			}
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		stagingDir := filepath.Join(t.TempDir(), "staging")
		_, _, err := DownloadAndStage(
			t.Context(),
			srv.Client(),
			verifier,
			srv.URL+"/manifest.json",
			srv.URL+"/oversize.bin",
			stagingDir,
		)
		if !errors.Is(err, ErrArtifactTooLarge) {
			t.Errorf("DownloadAndStage(oversize) error = %v, want %v", err, ErrArtifactTooLarge)
		}
		assertEmptyDir(t, stagingDir)
	})
}

func TestGenerativeOTATamperRejection(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	signer, err := keytable.GenerateSignerV1("ota-gen-authority-v1")
	if err != nil {
		t.Fatalf("seed=%d GenerateSignerV1() error: %v", seed, err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("seed=%d NewVerifier() error: %v", seed, err)
	}

	const iterations = 60
	for iter := range iterations {
		size := 1 + rng.IntN(4096)
		artifact := make([]byte, size)
		for i := range artifact {
			artifact[i] = byte(rng.Uint32())
		}
		version := fmt.Sprintf("v%d.%d.%d", rng.IntN(5), rng.IntN(20), iter)
		artifactName := fmt.Sprintf("endpoint-gen-%d.bin", iter)

		manifest, err := SignReleaseManifest(signer, version, artifactName, artifact)
		if err != nil {
			t.Fatalf("seed=%d iter=%d SignReleaseManifest() error: %v", seed, iter, err)
		}
		if err := VerifyReleaseManifest(verifier, manifest, artifact); err != nil {
			t.Fatalf("seed=%d iter=%d VerifyReleaseManifest(valid) error: %v", seed, iter, err)
		}

		// Randomly choose a tamper mutation; EVERY mutation must fail closed.
		tamperManifest := *manifest
		tamperArtifact := append([]byte(nil), artifact...)
		mode := rng.IntN(7)
		switch mode {
		case 0: // Flip random bit in artifact
			idx := rng.IntN(len(tamperArtifact))
			tamperArtifact[idx] ^= byte(1 << uint(rng.IntN(8)))
		case 1: // Truncate or extend artifact
			if len(tamperArtifact) > 1 && rng.IntN(2) == 0 {
				tamperArtifact = tamperArtifact[:len(tamperArtifact)-1]
			} else {
				tamperArtifact = append(tamperArtifact, byte(rng.Uint32()))
			}
		case 2: // Flip random bit in ECDSA signature
			raw, decErr := base64.StdEncoding.DecodeString(tamperManifest.ECDSASigB64)
			if decErr != nil {
				t.Fatalf("decode ECDSA sig: %v", decErr)
			}
			raw[rng.IntN(len(raw))] ^= byte(1 << uint(rng.IntN(8)))
			tamperManifest.ECDSASigB64 = base64.StdEncoding.EncodeToString(raw)
		case 3: // Flip random bit in ML-DSA signature
			raw, decErr := base64.StdEncoding.DecodeString(tamperManifest.MLDSASigB64)
			if decErr != nil {
				t.Fatalf("decode ML-DSA sig: %v", decErr)
			}
			raw[rng.IntN(len(raw))] ^= byte(1 << uint(rng.IntN(8)))
			tamperManifest.MLDSASigB64 = base64.StdEncoding.EncodeToString(raw)
		case 4: // Tamper manifest Version
			tamperManifest.Version += "-tampered"
		case 5: // Tamper manifest ArtifactName
			tamperManifest.ArtifactName += ".evil"
		case 6: // Tamper manifest SuiteVersion
			tamperManifest.SuiteVersion = int32(2 + rng.IntN(10))
		}

		if err := VerifyReleaseManifest(verifier, &tamperManifest, tamperArtifact); err == nil {
			t.Fatalf("seed=%d iter=%d mode=%d VerifyReleaseManifest(tampered) = nil, want error", seed, iter, mode)
		}
	}
}

var (
	fuzzOTASetupOnce sync.Once
	fuzzOTASigner    *keytable.SignerV1
	fuzzOTAVerifier  *keytable.Verifier
	fuzzOTASetupErr  error
)

func initFuzzOTACrypto() (*keytable.SignerV1, *keytable.Verifier, error) {
	fuzzOTASetupOnce.Do(func() {
		fuzzOTASigner, fuzzOTASetupErr = keytable.GenerateSignerV1("ota-fuzz-v1")
		if fuzzOTASetupErr != nil {
			return
		}
		fuzzOTAVerifier, fuzzOTASetupErr = keytable.NewVerifier(
			rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
			fuzzOTASigner.PublicKeyV1(),
		)
	})
	return fuzzOTASigner, fuzzOTAVerifier, fuzzOTASetupErr
}

func FuzzVerifyReleaseManifest(f *testing.F) {
	signer, verifier, err := initFuzzOTACrypto()
	if err != nil {
		f.Fatalf("initFuzzOTACrypto() error: %v", err)
	}
	validArtifact := []byte("rcn-endpoint-fuzz-binary")
	validManifest, err := SignReleaseManifest(signer, "v1.0.0", "endpoint-linux-arm64", validArtifact)
	if err != nil {
		f.Fatalf("SignReleaseManifest() error: %v", err)
	}
	validJSON, err := json.Marshal(validManifest)
	if err != nil {
		f.Fatalf("json.Marshal() error: %v", err)
	}

	f.Add(validJSON, validArtifact)
	f.Add([]byte(`{}`), []byte{})
	f.Add([]byte(`{"version":"v1","suite_version":1,"key_id":"ota-fuzz-v1"}`), []byte("abc"))
	f.Add([]byte(`not json`), []byte("payload"))

	f.Fuzz(func(t *testing.T, manifestJSON []byte, artifact []byte) {
		m, decErr := decodeStrictManifestJSON(manifestJSON)
		if decErr != nil {
			return
		}
		verifyErr := VerifyReleaseManifest(verifier, m, artifact)
		if verifyErr != nil {
			return
		}
		// Any manifest+artifact accepted by VerifyReleaseManifest MUST satisfy
		// suite V1, exact size match, and identical re-verification.
		if m.SuiteVersion != int32(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1) {
			t.Fatalf("accepted non-V1 suite version %d", m.SuiteVersion)
		}
		if int64(len(artifact)) != m.SizeBytes {
			t.Fatalf("accepted artifact len %d != SizeBytes %d", len(artifact), m.SizeBytes)
		}
		if err := VerifyReleaseManifest(verifier, m, artifact); err != nil {
			t.Fatalf("non-deterministic VerifyReleaseManifest result: %v", err)
		}
	})
}

type repeatingByteReader struct {
	pattern   byte
	remaining int64
}

func (r *repeatingByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := range n {
		p[i] = r.pattern
	}
	r.remaining -= int64(n)
	return n, nil
}

func TestManifestSizeBoundsAndStreamingHelpers(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("ota-stream-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}

	// Verify MaxArtifactBytes is 256 MiB and accommodates >64 MiB Alpine rootfs images
	// (e.g., 67 MiB) via streaming without allocating 67 MiB on the heap.
	const size67MiB int64 = 67 << 20
	if MaxArtifactBytes != 256<<20 {
		t.Fatalf("MaxArtifactBytes = %d, want %d (256 MiB)", MaxArtifactBytes, int64(256<<20))
	}

	manifest67, err := SignReleaseManifestReader(signer, "v2.4.0", "rcn_os_update.img.gz", &repeatingByteReader{
		pattern:   0x5a,
		remaining: size67MiB,
	}, 0)
	if err != nil {
		t.Fatalf("SignReleaseManifestReader(67 MiB) error: %v", err)
	}
	if manifest67.SizeBytes != size67MiB {
		t.Fatalf("manifest67.SizeBytes = %d, want %d", manifest67.SizeBytes, size67MiB)
	}

	raw67, err := json.Marshal(manifest67)
	if err != nil {
		t.Fatalf("json.Marshal(manifest67) error: %v", err)
	}
	parsed67, err := ParseReleaseManifest(raw67)
	if err != nil {
		t.Fatalf("ParseReleaseManifest(67 MiB) error: %v", err)
	}
	if err := VerifyReleaseManifestReader(verifier, parsed67, &repeatingByteReader{
		pattern:   0x5a,
		remaining: size67MiB,
	}); err != nil {
		t.Fatalf("VerifyReleaseManifestReader(67 MiB valid) error: %v", err)
	}

	// Tampered byte in 67 MiB stream must fail with ErrHashMismatch.
	if err := VerifyReleaseManifestReader(verifier, parsed67, &repeatingByteReader{
		pattern:   0x5b,
		remaining: size67MiB,
	}); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("VerifyReleaseManifestReader(67 MiB tampered) error = %v, want %v", err, ErrHashMismatch)
	}

	// Truncated stream must fail with ErrSizeMismatch.
	if err := VerifyReleaseManifestReader(verifier, parsed67, &repeatingByteReader{
		pattern:   0x5a,
		remaining: size67MiB - 1,
	}); !errors.Is(err, ErrSizeMismatch) {
		t.Errorf("VerifyReleaseManifestReader(truncated) error = %v, want %v", err, ErrSizeMismatch)
	}

	// Boundary checks on ParseReleaseManifest: exact 256 MiB valid, 256 MiB + 1 rejected.
	exact256 := *manifest67
	exact256.SizeBytes = MaxArtifactBytes
	raw256, err := json.Marshal(&exact256)
	if err != nil {
		t.Fatalf("json.Marshal(256 MiB) error: %v", err)
	}
	if _, err := ParseReleaseManifest(raw256); err != nil {
		t.Errorf("ParseReleaseManifest(256 MiB exact) error: %v", err)
	}

	over256 := *manifest67
	over256.SizeBytes = MaxArtifactBytes + 1
	rawOver256, err := json.Marshal(&over256)
	if err != nil {
		t.Fatalf("json.Marshal(256 MiB + 1) error: %v", err)
	}
	if _, err := ParseReleaseManifest(rawOver256); !errors.Is(err, ErrArtifactTooLarge) || !errors.Is(err, ErrInvalidManifest) {
		t.Errorf("ParseReleaseManifest(256 MiB + 1) error = %v, want both ErrArtifactTooLarge and ErrInvalidManifest", err)
	}

	// SignReleaseManifestReader rejects streams exceeding custom maxBytes and MaxArtifactBytes.
	if _, err := SignReleaseManifestReader(signer, "v2.4.1", "too-big.img.gz", &repeatingByteReader{
		pattern:   0xaa,
		remaining: 2048,
	}, 1024); !errors.Is(err, ErrArtifactTooLarge) {
		t.Errorf("SignReleaseManifestReader(>maxBytes) error = %v, want %v", err, ErrArtifactTooLarge)
	}
	if _, err := SignReleaseManifestReader(signer, "v2.4.1", "too-big.img.gz", &repeatingByteReader{
		pattern:   0xaa,
		remaining: MaxArtifactBytes + 1,
	}, 0); !errors.Is(err, ErrArtifactTooLarge) {
		t.Errorf("SignReleaseManifestReader(>MaxArtifactBytes) error = %v, want %v", err, ErrArtifactTooLarge)
	}
}

func TestCheckAndStageRelease_ManifestDrivenAssetSelection(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("ota-select-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}

	updateArtifact := []byte("verified-rcn-os-update-payload-v2.4.0")
	manifest, err := SignReleaseManifest(signer, "v2.4.0", "rcn_os_update.img.gz", updateArtifact)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal(manifest) error: %v", err)
	}

	newMultiAssetServer := func(t *testing.T, servedManifest []byte, includeManifest, includeTarget bool) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		var wrongAssetHits atomic.Int32
		var targetAssetHits atomic.Int32
		var srv *httptest.Server

		mux := http.NewServeMux()
		mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			assets := []GithubAsset{
				{Name: "rcn_os.img.gz", BrowserDownloadUrl: srv.URL + "/assets/rcn_os.img.gz"},
				{Name: "rcn_os.img.gz.sha256", BrowserDownloadUrl: srv.URL + "/assets/rcn_os.img.gz.sha256"},
			}
			if includeTarget {
				assets = append(assets, GithubAsset{
					Name:               "rcn_os_update.img.gz",
					BrowserDownloadUrl: srv.URL + "/assets/rcn_os_update.img.gz",
				})
			}
			assets = append(assets, GithubAsset{
				Name:               "rcn_os_update.img.gz.sha256",
				BrowserDownloadUrl: srv.URL + "/assets/rcn_os_update.img.gz.sha256",
			})
			if includeManifest {
				assets = append(assets, GithubAsset{
					Name:               "release-manifest.json",
					BrowserDownloadUrl: srv.URL + "/assets/release-manifest.json",
				})
			}
			resp := GithubReleaseResult{
				Name:    "RCN OS v2.4.0",
				TagName: "v2.4.0",
				Assets:  assets,
			}
			_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
		})
		mux.HandleFunc("/assets/rcn_os.img.gz", func(w http.ResponseWriter, r *http.Request) {
			wrongAssetHits.Add(1)
			_, _ = w.Write([]byte("wrong-full-disk-image")) // Test fixture response writer.
		})
		mux.HandleFunc("/assets/rcn_os.img.gz.sha256", func(w http.ResponseWriter, r *http.Request) {
			wrongAssetHits.Add(1)
			_, _ = w.Write([]byte("sha256-full")) // Test fixture response writer.
		})
		mux.HandleFunc("/assets/rcn_os_update.img.gz.sha256", func(w http.ResponseWriter, r *http.Request) {
			wrongAssetHits.Add(1)
			_, _ = w.Write([]byte("sha256-update")) // Test fixture response writer.
		})
		mux.HandleFunc("/assets/rcn_os_update.img.gz", func(w http.ResponseWriter, r *http.Request) {
			targetAssetHits.Add(1)
			_, _ = w.Write(updateArtifact) // Test fixture response writer.
		})
		mux.HandleFunc("/assets/release-manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(servedManifest) // Test fixture response writer.
		})
		srv = httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv, &wrongAssetHits, &targetAssetHits
	}

	t.Run("selects_manifest_artifact_even_when_full_image_is_first_asset", func(t *testing.T) {
		t.Parallel()
		srv, wrongHits, targetHits := newMultiAssetServer(t, manifestJSON, true, true)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		var stagedVersion string
		gotManifest, stagedPath, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL: srv.URL + "/releases/latest",
			// Intentionally leave ArtifactName empty so selection MUST come from release-manifest.json.
			ArtifactName: "",
			StagingDir:   stagingDir,
			Verifier:     verifier,
			Client:       srv.Client(),
			OnStaged: func(m *ReleaseManifest, path string) {
				stagedVersion = m.Version
			},
		})
		if err != nil {
			t.Fatalf("CheckAndStageRelease() error: %v", err)
		}
		if wrongHits.Load() != 0 {
			t.Fatalf("wrong non-manifest assets were fetched %d times, want 0", wrongHits.Load())
		}
		if targetHits.Load() != 1 {
			t.Fatalf("target asset rcn_os_update.img.gz fetched %d times, want 1", targetHits.Load())
		}
		if gotManifest.Version != "v2.4.0" || gotManifest.ArtifactName != "rcn_os_update.img.gz" {
			t.Fatalf("gotManifest = %+v, want v2.4.0 / rcn_os_update.img.gz", gotManifest)
		}
		if stagedVersion != "v2.4.0" {
			t.Errorf("OnStaged version = %q, want v2.4.0", stagedVersion)
		}
		stagedBytes, err := os.ReadFile(stagedPath)
		if err != nil {
			t.Fatalf("ReadFile(%q) error: %v", stagedPath, err)
		}
		if !bytes.Equal(stagedBytes, updateArtifact) {
			t.Errorf("staged bytes = %q, want %q", stagedBytes, updateArtifact)
		}
	})

	t.Run("skips_download_when_current_version_matches_manifest", func(t *testing.T) {
		t.Parallel()
		srv, wrongHits, targetHits := newMultiAssetServer(t, manifestJSON, true, true)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		var onStagedCalled bool
		gotManifest, stagedPath, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL:     srv.URL + "/releases/latest",
			ArtifactName:   "rcn_os_update.img.gz",
			CurrentVersion: "v2.4.0",
			StagingDir:     stagingDir,
			Verifier:       verifier,
			Client:         srv.Client(),
			OnStaged: func(*ReleaseManifest, string) {
				onStagedCalled = true
			},
		})
		if err != nil {
			t.Fatalf("CheckAndStageRelease(up-to-date) error: %v", err)
		}
		if gotManifest == nil || gotManifest.Version != "v2.4.0" {
			t.Fatalf("gotManifest = %+v, want version v2.4.0", gotManifest)
		}
		if stagedPath != "" || onStagedCalled {
			t.Errorf("up-to-date release staged unexpected file (stagedPath=%q, onStaged=%v)", stagedPath, onStagedCalled)
		}
		if wrongHits.Load() != 0 || targetHits.Load() != 0 {
			t.Errorf("up-to-date release downloaded assets (wrong=%d, target=%d), want 0", wrongHits.Load(), targetHits.Load())
		}
		assertEmptyDir(t, stagingDir)
	})

	t.Run("rejects_manifest_artifact_name_mismatch", func(t *testing.T) {
		t.Parallel()
		srv, wrongHits, targetHits := newMultiAssetServer(t, manifestJSON, true, true)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		_, _, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL:   srv.URL + "/releases/latest",
			ArtifactName: "other_artifact.img.gz",
			StagingDir:   stagingDir,
			Verifier:     verifier,
			Client:       srv.Client(),
		})
		if !errors.Is(err, ErrArtifactNameMismatch) {
			t.Fatalf("CheckAndStageRelease(mismatch) error = %v, want %v", err, ErrArtifactNameMismatch)
		}
		if wrongHits.Load() != 0 || targetHits.Load() != 0 {
			t.Errorf("mismatch case downloaded assets (wrong=%d, target=%d), want 0", wrongHits.Load(), targetHits.Load())
		}
		assertEmptyDir(t, stagingDir)
	})

	t.Run("rejects_missing_release_manifest", func(t *testing.T) {
		t.Parallel()
		srv, wrongHits, targetHits := newMultiAssetServer(t, manifestJSON, false, true)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		_, _, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL: srv.URL + "/releases/latest",
			StagingDir: stagingDir,
			Verifier:   verifier,
			Client:     srv.Client(),
		})
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("CheckAndStageRelease(missing manifest) error = %v, want %v", err, ErrInvalidManifest)
		}
		if wrongHits.Load() != 0 || targetHits.Load() != 0 {
			t.Errorf("missing manifest downloaded assets (wrong=%d, target=%d), want 0", wrongHits.Load(), targetHits.Load())
		}
		assertEmptyDir(t, stagingDir)
	})

	t.Run("rejects_invalid_v1_signature_before_downloading_artifact", func(t *testing.T) {
		t.Parallel()
		tampered := *manifest
		tampered.Version = "v9.9.9"
		tamperedJSON, err := json.Marshal(&tampered)
		if err != nil {
			t.Fatalf("json.Marshal(tampered) error: %v", err)
		}

		srv, wrongHits, targetHits := newMultiAssetServer(t, tamperedJSON, true, true)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		_, _, err = CheckAndStageRelease(t.Context(), Config{
			ReleaseURL: srv.URL + "/releases/latest",
			StagingDir: stagingDir,
			Verifier:   verifier,
			Client:     srv.Client(),
		})
		if !errors.Is(err, keytable.ErrInvalidSignature) {
			t.Fatalf("CheckAndStageRelease(invalid sig) error = %v, want %v", err, keytable.ErrInvalidSignature)
		}
		if wrongHits.Load() != 0 || targetHits.Load() != 0 {
			t.Errorf("invalid sig downloaded assets (wrong=%d, target=%d), want 0", wrongHits.Load(), targetHits.Load())
		}
		assertEmptyDir(t, stagingDir)
	})

	t.Run("rejects_missing_manifest_target_asset_without_fallback", func(t *testing.T) {
		t.Parallel()
		srv, wrongHits, targetHits := newMultiAssetServer(t, manifestJSON, true, false)
		stagingDir := filepath.Join(t.TempDir(), "staging")

		_, _, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL: srv.URL + "/releases/latest",
			StagingDir: stagingDir,
			Verifier:   verifier,
			Client:     srv.Client(),
		})
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("CheckAndStageRelease(missing target asset) error = %v, want %v", err, ErrInvalidManifest)
		}
		if wrongHits.Load() != 0 || targetHits.Load() != 0 {
			t.Errorf("missing target asset fell back to wrong asset (wrong=%d, target=%d), want 0", wrongHits.Load(), targetHits.Load())
		}
		assertEmptyDir(t, stagingDir)
	})
}

func TestVersionRollbackProtection(t *testing.T) {
	t.Parallel()

	t.Run("compareVersions_semver_rules", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			a, b    string
			wantCmp int
			wantOK  bool
		}{
			{a: "v0.0.9", b: "v0.1.0", wantCmp: -1, wantOK: true},
			{a: "v0.1.0-rc1", b: "v0.1.0", wantCmp: -1, wantOK: true},
			{a: "v0.1.0-alpha", b: "v0.1.0-alpha.1", wantCmp: -1, wantOK: true},
			{a: "v0.1.0-rc.2", b: "v0.1.0-rc.10", wantCmp: -1, wantOK: true},
			{a: "v0.1.0-1", b: "v0.1.0-alpha", wantCmp: -1, wantOK: true},
			{a: "v0.1.0", b: "v0.1.0", wantCmp: 0, wantOK: true},
			{a: "0.1.0", b: "v0.1.0+build.123", wantCmp: 0, wantOK: true},
			{a: "v0.1.1", b: "v0.1.0", wantCmp: 1, wantOK: true},
			{a: "v0.2.0", b: "v0.1.0", wantCmp: 1, wantOK: true},
			{a: "v1.0.0", b: "v0.99.99", wantCmp: 1, wantOK: true},
			{a: "v0.1.0", b: "dev", wantCmp: 0, wantOK: false},
			{a: "dev", b: "v0.1.0", wantCmp: 0, wantOK: false},
			{a: "v01.0.0", b: "v1.0.0", wantCmp: 0, wantOK: false},
		}
		for _, tc := range cases {
			gotCmp, gotOK := compareVersions(tc.a, tc.b)
			if gotOK != tc.wantOK || gotCmp != tc.wantCmp {
				t.Errorf("compareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, gotCmp, gotOK, tc.wantCmp, tc.wantOK)
			}
		}
	})

	signer, err := keytable.GenerateSignerV1("ota-rollback-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}

	const currentVersion = "v0.1.0"
	artifact := []byte("signed-release-payload")

	tests := []struct {
		name         string
		manifestVer  string
		wantErr      error
		wantStaged   bool
		wantArtFires int32
	}{
		{
			name:         "reject_older_patch_v0.0.9",
			manifestVer:  "v0.0.9",
			wantErr:      ErrVersionRollback,
			wantStaged:   false,
			wantArtFires: 0,
		},
		{
			name:         "reject_prerelease_v0.1.0-rc1",
			manifestVer:  "v0.1.0-rc1",
			wantErr:      ErrVersionRollback,
			wantStaged:   false,
			wantArtFires: 0,
		},
		{
			name:         "reject_non_semver_dev_replacing_semver",
			manifestVer:  "dev",
			wantErr:      ErrVersionRollback,
			wantStaged:   false,
			wantArtFires: 0,
		},
		{
			name:         "reject_non_semver_legacy_replacing_semver",
			manifestVer:  "nightly-20250101",
			wantErr:      ErrVersionRollback,
			wantStaged:   false,
			wantArtFires: 0,
		},
		{
			name:         "skip_equal_v0.1.0",
			manifestVer:  "v0.1.0",
			wantErr:      nil,
			wantStaged:   false,
			wantArtFires: 0,
		},
		{
			name:         "accept_newer_patch_v0.1.1",
			manifestVer:  "v0.1.1",
			wantErr:      nil,
			wantStaged:   true,
			wantArtFires: 1,
		},
		{
			name:         "accept_newer_minor_v0.2.0",
			manifestVer:  "v0.2.0",
			wantErr:      nil,
			wantStaged:   true,
			wantArtFires: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			manifest, err := SignReleaseManifest(signer, tc.manifestVer, "rcn_os_update.img.gz", artifact)
			if err != nil {
				t.Fatalf("SignReleaseManifest(%q) error: %v", tc.manifestVer, err)
			}
			manifestJSON, err := json.Marshal(manifest)
			if err != nil {
				t.Fatalf("json.Marshal() error: %v", err)
			}

			var artifactHits atomic.Int32
			var srv *httptest.Server
			mux := http.NewServeMux()
			mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
				resp := GithubReleaseResult{
					Name:    tc.manifestVer,
					TagName: tc.manifestVer,
					Assets: []GithubAsset{
						{Name: "release-manifest.json", BrowserDownloadUrl: srv.URL + "/manifest.json"},
						{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: srv.URL + "/update.img.gz"},
					},
				}
				_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
			})
			mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(manifestJSON) // Test fixture response writer.
			})
			mux.HandleFunc("/update.img.gz", func(w http.ResponseWriter, r *http.Request) {
				artifactHits.Add(1)
				_, _ = w.Write(artifact) // Test fixture response writer.
			})
			srv = httptest.NewServer(mux)
			defer srv.Close()

			stagingDir := filepath.Join(t.TempDir(), "staging")
			gotManifest, stagedPath, err := CheckAndStageRelease(t.Context(), Config{
				ReleaseURL:     srv.URL + "/releases/latest",
				ArtifactName:   "rcn_os_update.img.gz",
				CurrentVersion: currentVersion,
				StagingDir:     stagingDir,
				Verifier:       verifier,
				Client:         srv.Client(),
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CheckAndStageRelease(%s) error = %v, want %v", tc.manifestVer, err, tc.wantErr)
			}
			if got := artifactHits.Load(); got != tc.wantArtFires {
				t.Errorf("artifact download count = %d, want %d", got, tc.wantArtFires)
			}
			if tc.wantStaged {
				if stagedPath == "" || gotManifest == nil || gotManifest.Version != tc.manifestVer {
					t.Errorf("expected staged artifact for %s, got manifest=%+v path=%q", tc.manifestVer, gotManifest, stagedPath)
				}
			} else {
				if stagedPath != "" {
					t.Errorf("expected no staged artifact for %s, got path=%q", tc.manifestVer, stagedPath)
				}
				assertEmptyDir(t, stagingDir)
			}
		})
	}

	if upToDate, err := checkReleaseVersion("dev", "v0.1.0", "current"); upToDate || !errors.Is(err, ErrVersionRollback) {
		t.Errorf("checkReleaseVersion(dev, v0.1.0) = (%v, %v), want (false, %v)", upToDate, err, ErrVersionRollback)
	}
	if upToDate, err := checkReleaseVersion("v0.1.0", "dev", "current"); upToDate || err != nil {
		t.Errorf("checkReleaseVersion(v0.1.0, dev) = (%v, %v), want (false, nil)", upToDate, err)
	}
	if upToDate, err := checkReleaseVersion("dev", "dev", "current"); !upToDate || err != nil {
		t.Errorf("checkReleaseVersion(dev, dev) = (%v, %v), want (true, nil)", upToDate, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestUpdaterSSRFHTTPDowngradeAndRedirectGuard(t *testing.T) {
	t.Parallel()

	// Default updater clients for HTTPS ReleaseURL enforce TLS 1.3.
	metaClient, artifactClient := updaterClients(nil, "https://api.github.com/repos/retrocompnet/rcn-os/releases/latest")
	for _, c := range []*http.Client{metaClient, artifactClient} {
		tr, ok := c.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("default updater client missing TLS 1.3 MinVersion: %+v", c.Transport)
		}
	}

	// validateDownloadURL rejects HTTP downgrades and private/loopback/overlay/link-local/multicast IPs.
	const httpsBase = "https://updates.example.com/releases/latest"
	badHTTPS := []string{
		"http://updates.example.com/manifest.json",
		"file:///etc/passwd",
		"https://127.0.0.1/a",
		"https://[::1]/a",
		"https://localhost/a",
		"https://box.local/a",
		"https://169.254.169.254/latest/meta-data",
		"https://[fe80::1]/a",
		"https://224.0.0.1/a",
		"https://0.0.0.0/a",
		"https://0.1.2.3/a",
		"https://100.64.0.1/a",
		"https://100.127.255.254/a",
		"https://240.0.0.1/a",
		"https://192.168.1.1/a",
		"https://172.16.0.1/a",
		"https://10.0.0.1/a",
		"https://10.253.0.1/a",
		"https://10.128.0.1/a",
		"https://10.254.0.1/a",
		"https://192.0.0.1/a",
		"https://192.0.2.1/a",
		"https://192.88.99.1/a",
		"https://198.18.0.1/a",
		"https://198.51.100.1/a",
		"https://203.0.113.1/a",
		"https://[::169.254.169.254]/a",
		"https://[::10.253.0.1]/a",
		"https://[64:ff9b::169.254.169.254]/a",
		"https://[64:ff9b::10.253.0.1]/a",
		"https://[64:ff9b:1::1]/a",
		"https://[::ffff:0:169.254.169.254]/a",
		"https://[fec0::1]/a",
		"https://[100::1]/a",
		"https://[2001::1]/a",
		"https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/a",
		"https://[2001:2::1]/a",
		"https://[2001:db8::1]/a",
		"https://[2002:a9fe:a9fe::1]/a",
		"https://[2002:0afd:0001::1]/a",
		"https://[5f00::1]/a",
		"https://[3fff::1]/a",
		"https://[2001:10::1]/a",
		"https://[2001:20::1]/a",
		"https://[2001:30::1]/a",
		"https://[2001:3::1]/a",
		"https://[200::1]/a",
		"https://[4000::1]/a",
		"https://[fc00::1]/a",
		"https://[fd00::1]/a",
		"https://[fe00::1]/a",
	}
	for _, u := range badHTTPS {
		if err := validateDownloadURL(httpsBase, u); !errors.Is(err, ErrDisallowedURL) {
			t.Errorf("validateDownloadURL(%q, %q) = %v, want %v", httpsBase, u, err, ErrDisallowedURL)
		}
	}
	if err := validateDownloadURL(httpsBase, "https://objects.githubusercontent.com/rcn_os_update.img.gz"); err != nil {
		t.Errorf("validateDownloadURL(valid https) unexpected error: %v", err)
	}
	if err := validateDownloadURL(httpsBase, "https://[2606:4700:4700::1111]/rcn_os_update.img.gz"); err != nil {
		t.Errorf("validateDownloadURL(global unicast IPv6) unexpected error: %v", err)
	}
	if isDisallowedDownloadIP(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Errorf("isDisallowedDownloadIP(2606:4700:4700::1111) = true, want false")
	}

	// Loopback HTTP base URL allows loopback HTTP targets, but blocks SSRF to non-loopback HTTP.
	const loopbackBase = "http://127.0.0.1:18080/releases/latest"
	if err := validateDownloadURL(loopbackBase, "http://127.0.0.1:18080/manifest.json"); err != nil {
		t.Errorf("validateDownloadURL(loopback http) unexpected error: %v", err)
	}
	for _, u := range []string{"http://169.254.169.254/latest", "http://192.168.1.1/x", "http://evil.com/x"} {
		if err := validateDownloadURL(loopbackBase, u); !errors.Is(err, ErrDisallowedURL) {
			t.Errorf("validateDownloadURL(loopback, %q) = %v, want %v", u, err, ErrDisallowedURL)
		}
	}

	signer, err := keytable.GenerateSignerV1("ota-ssrf-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	artifact := []byte("signed-payload")
	manifest, err := SignReleaseManifest(signer, "v2.0.0", "rcn_os_update.img.gz", artifact)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}

	// Mock HTTPS transport testing manifest HTTP downgrade, artifact SSRF, and HTTPS->HTTP redirect.
	t.Run("reject_manifest_http_downgrade_and_artifact_ssrf", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			manifestURL string
			artifactURL string
		}{
			{
				name:        "http_downgrade_manifest",
				manifestURL: "http://updates.example.com/manifest.json",
				artifactURL: "https://updates.example.com/update.img.gz",
			},
			{
				name:        "ssrf_metadata_artifact",
				manifestURL: "https://updates.example.com/manifest.json",
				artifactURL: "https://169.254.169.254/latest/meta-data",
			},
			{
				name:        "ssrf_overlay_artifact",
				manifestURL: "https://updates.example.com/manifest.json",
				artifactURL: "https://10.253.0.1/update.img.gz",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						switch req.URL.String() {
						case httpsBase:
							rel := GithubReleaseResult{
								Name:    "v2.0.0",
								TagName: "v2.0.0",
								Assets: []GithubAsset{
									{Name: "release-manifest.json", BrowserDownloadUrl: tc.manifestURL},
									{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: tc.artifactURL},
								},
							}
							b, _ := json.Marshal(rel)
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     make(http.Header),
								Body:       io.NopCloser(bytes.NewReader(b)),
								Request:    req,
							}, nil
						case "https://updates.example.com/manifest.json":
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     make(http.Header),
								Body:       io.NopCloser(bytes.NewReader(manifestJSON)),
								Request:    req,
							}, nil
						default:
							return nil, fmt.Errorf("unexpected transport dial to %q", req.URL.String())
						}
					}),
				}
				stagingDir := filepath.Join(t.TempDir(), "staging")
				_, _, err := CheckAndStageRelease(t.Context(), Config{
					ReleaseURL: httpsBase,
					StagingDir: stagingDir,
					Verifier:   verifier,
					Client:     client,
				})
				if !errors.Is(err, ErrDisallowedURL) {
					t.Errorf("CheckAndStageRelease(%s) error = %v, want %v", tc.name, err, ErrDisallowedURL)
				}
				assertEmptyDir(t, stagingDir)
			})
		}
	})

	t.Run("reject_https_to_http_and_ssrf_redirects", func(t *testing.T) {
		t.Parallel()

		for _, loc := range []string{
			"http://updates.example.com/downgraded.bin",
			"https://169.254.169.254/latest/meta-data",
			"https://127.0.0.1/secret",
		} {
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch req.URL.String() {
					case "https://updates.example.com/manifest.json":
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(bytes.NewReader(manifestJSON)),
							Request:    req,
						}, nil
					case "https://updates.example.com/artifact.bin":
						h := make(http.Header)
						h.Set("Location", loc)
						return &http.Response{
							StatusCode: http.StatusFound,
							Header:     h,
							Body:       io.NopCloser(bytes.NewReader(nil)),
							Request:    req,
						}, nil
					default:
						return nil, fmt.Errorf("redirect guard failed to block %q", req.URL.String())
					}
				}),
			}
			stagingDir := filepath.Join(t.TempDir(), "staging")
			_, _, err := DownloadAndStage(
				t.Context(),
				client,
				verifier,
				"https://updates.example.com/manifest.json",
				"https://updates.example.com/artifact.bin",
				stagingDir,
			)
			if !errors.Is(err, ErrDisallowedURL) {
				t.Errorf("DownloadAndStage(redirect -> %q) error = %v, want %v", loc, err, ErrDisallowedURL)
			}
			assertEmptyDir(t, stagingDir)
		}
	})

	t.Run("reject_loopback_redirect_to_metadata_ip", func(t *testing.T) {
		t.Parallel()

		mux := http.NewServeMux()
		mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(manifestJSON)
		})
		mux.HandleFunc("/artifact.bin", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		stagingDir := filepath.Join(t.TempDir(), "staging")
		_, _, err := DownloadAndStage(
			t.Context(),
			srv.Client(),
			verifier,
			srv.URL+"/manifest.json",
			srv.URL+"/artifact.bin",
			stagingDir,
		)
		if !errors.Is(err, ErrDisallowedURL) {
			t.Errorf("DownloadAndStage(loopback redirect to metadata) error = %v, want %v", err, ErrDisallowedURL)
		}
		assertEmptyDir(t, stagingDir)
	})

	t.Run("non_nil_configured_client_enforces_tls13_and_dial_ip_guard", func(t *testing.T) {
		t.Parallel()

		var serverHits atomic.Int32
		loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serverHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer loopbackSrv.Close()

		origTr := &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS10,
			},
		}
		configuredClients := []*http.Client{
			{}, // nil Transport must still get hardened default transport
			{Transport: origTr},
		}

		blockedTargets := []string{
			"127.0.0.1:443",
			"[::1]:443",
			"169.254.169.254:443",
			"192.168.1.1:443",
			"10.253.0.1:443",
			"0.1.2.3:443",
			"100.64.0.1:443",
			"192.0.0.1:443",
			"192.0.2.1:443",
			"192.88.99.1:443",
			"198.18.0.1:443",
			"198.51.100.1:443",
			"203.0.113.1:443",
			"240.0.0.1:443",
			"[::169.254.169.254]:443",
			"[::10.253.0.1]:443",
			"[64:ff9b::169.254.169.254]:443",
			"[64:ff9b::10.253.0.1]:443",
			"[64:ff9b:1::1]:443",
			"[::ffff:0:169.254.169.254]:443",
			"[fec0::1]:443",
			"[100::1]:443",
			"[2001::1]:443",
			"[2001:2::1]:443",
			"[2001:db8::1]:443",
			"[2002:a9fe:a9fe::1]:443",
			"[5f00::1]:443",
			"[3fff::1]:443",
			"[2001:10::1]:443",
			"[2001:20::1]:443",
			"[2001:30::1]:443",
			"[2001:3::1]:443",
			"[200::1]:443",
			"[4000::1]:443",
			"[fc00::1]:443",
			"[fe00::1]:443",
		}
		for i, cfgClient := range configuredClients {
			safe := newSafeHTTPClient(cfgClient, httpsBase, 5*time.Second)
			tr, ok := safe.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("case %d: Transport type = %T, want *http.Transport", i, safe.Transport)
			}
			if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
				t.Fatalf("case %d: TLSClientConfig.MinVersion = %v, want TLS 1.3", i, tr.TLSClientConfig)
			}
			if tr.DialContext == nil {
				t.Fatalf("case %d: DialContext is nil, want IP guard", i)
			}
			for _, addr := range blockedTargets {
				if _, err := tr.DialContext(t.Context(), "tcp", addr); !errors.Is(err, ErrDisallowedURL) {
					t.Errorf("case %d: DialContext(%q) error = %v, want %v", i, addr, err, ErrDisallowedURL)
				}
			}
			if _, err := safe.Get(loopbackSrv.URL); !errors.Is(err, ErrDisallowedURL) {
				t.Errorf("case %d: safe.Get(%q) error = %v, want %v", i, loopbackSrv.URL, err, ErrDisallowedURL)
			}
		}
		if got := serverHits.Load(); got != 0 {
			t.Errorf("loopback server received %d hits despite dial IP guard, want 0", got)
		}
		// Original caller transport must not be mutated.
		if origTr.TLSClientConfig.MinVersion != tls.VersionTLS10 {
			t.Errorf("caller Transport TLSClientConfig was mutated to %x", origTr.TLSClientConfig.MinVersion)
		}

		// Loopback HTTP base URL must STILL enforce TLS 1.3 and block non-loopback
		// disallowed IPs in DialContext.
		safeLoopbackHTTP := newSafeHTTPClient(&http.Client{Transport: origTr}, loopbackBase, 5*time.Second)
		loopTr, ok := safeLoopbackHTTP.Transport.(*http.Transport)
		if !ok || loopTr.TLSClientConfig == nil || loopTr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("loopback HTTP client missing TLS 1.3 enforcement: %+v", safeLoopbackHTTP.Transport)
		}
		for _, addr := range []string{
			"169.254.169.254:443",
			"192.168.1.1:443",
			"10.253.0.1:443",
			"0.1.2.3:443",
			"100.64.0.1:443",
			"192.88.99.1:443",
			"240.0.0.1:443",
			"[::127.0.0.1]:443",
			"[::169.254.169.254]:443",
			"[2001::1]:443",
			"[2001:2::1]:443",
			"[2002:a9fe:a9fe::1]:443",
		} {
			if _, err := loopTr.DialContext(t.Context(), "tcp", addr); !errors.Is(err, ErrDisallowedURL) {
				t.Errorf("loopback HTTP DialContext(%q) error = %v, want %v", addr, err, ErrDisallowedURL)
			}
		}

		// When allowLoopback is true, IPv6 loopback [::1] must remain allowed
		// even though IPv6 outside 2000::/3 is otherwise rejected.
		var dialedV6Loopback string
		loopV6Tr := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, addr string) (net.Conn, error) {
				dialedV6Loopback = addr
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}, true, 0, nil)
		v6LoopConn, err := loopV6Tr.DialContext(t.Context(), "tcp", "[::1]:443")
		if err != nil {
			t.Fatalf("allowLoopback DialContext([::1]:443) unexpected error: %v", err)
		}
		_ = v6LoopConn.Close()
		if dialedV6Loopback != "[::1]:443" {
			t.Errorf("allowLoopback DialContext([::1]:443) dialed %q, want %q", dialedV6Loopback, "[::1]:443")
		}

		// httptest.NewTLSServer().Client() preserves RootCAs, enforces TLS 1.3,
		// allows loopback dial for its own loopback base URL, and blocks SSRF IPs.
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer tlsSrv.Close()
		safeTLS := newSafeHTTPClient(tlsSrv.Client(), tlsSrv.URL, 5*time.Second)
		tlsTr, ok := safeTLS.Transport.(*http.Transport)
		if !ok || tlsTr.TLSClientConfig == nil || tlsTr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("TLS test client missing TLS 1.3 enforcement: %+v", safeTLS.Transport)
		}
		resp, err := safeTLS.Get(tlsSrv.URL)
		if err != nil {
			t.Fatalf("safeTLS.Get(%q) unexpected error: %v", tlsSrv.URL, err)
		}
		_ = resp.Body.Close()
		if _, err := tlsTr.DialContext(t.Context(), "tcp", "169.254.169.254:443"); !errors.Is(err, ErrDisallowedURL) {
			t.Errorf("safeTLS DialContext(metadata IP) error = %v, want %v", err, ErrDisallowedURL)
		}
	})

	t.Run("loopback_https_base_url_and_tls_server", func(t *testing.T) {
		t.Parallel()

		const loopbackHTTPSv4 = "https://127.0.0.1:18443/releases/latest"
		const loopbackHTTPSv6 = "https://[::1]:18443/releases/latest"
		if err := validateDownloadURL(loopbackHTTPSv4, "https://127.0.0.1:18443/manifest.json"); err != nil {
			t.Errorf("validateDownloadURL(loopback https v4) unexpected error: %v", err)
		}
		if err := validateDownloadURL(loopbackHTTPSv4, "https://[::1]:18443/manifest.json"); err != nil {
			t.Errorf("validateDownloadURL(loopback https v4->v6) unexpected error: %v", err)
		}
		if err := validateDownloadURL(loopbackHTTPSv6, "https://[::1]:18443/manifest.json"); err != nil {
			t.Errorf("validateDownloadURL(loopback https v6) unexpected error: %v", err)
		}
		for _, bad := range []string{
			"http://127.0.0.1:18443/manifest.json",
			"http://[::1]:18443/manifest.json",
			"https://169.254.169.254/latest/meta-data",
			"https://[64:ff9b::169.254.169.254]/a",
			"https://localhost/manifest.json",
		} {
			if err := validateDownloadURL(loopbackHTTPSv4, bad); !errors.Is(err, ErrDisallowedURL) {
				t.Errorf("validateDownloadURL(loopback https, %q) = %v, want %v", bad, err, ErrDisallowedURL)
			}
		}
		if err := validateDownloadURL(httpsBase, "https://127.0.0.1:18443/manifest.json"); !errors.Is(err, ErrDisallowedURL) {
			t.Errorf("validateDownloadURL(non-loopback https, loopback target) = %v, want %v", err, ErrDisallowedURL)
		}

		var tlsSrv *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			resp := GithubReleaseResult{
				Name:    "v2.0.0",
				TagName: "v2.0.0",
				Assets: []GithubAsset{
					{Name: "release-manifest.json", BrowserDownloadUrl: tlsSrv.URL + "/manifest.json"},
					{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: tlsSrv.URL + "/update.img.gz"},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		})
		mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(manifestJSON)
		})
		mux.HandleFunc("/update.img.gz", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(artifact)
		})
		tlsSrv = httptest.NewTLSServer(mux)
		defer tlsSrv.Close()

		stagingDir := filepath.Join(t.TempDir(), "tls-staging")
		gotManifest, stagedPath, err := DownloadAndStage(
			t.Context(),
			tlsSrv.Client(),
			verifier,
			tlsSrv.URL+"/manifest.json",
			tlsSrv.URL+"/update.img.gz",
			stagingDir,
		)
		if err != nil {
			t.Fatalf("DownloadAndStage(httptest.NewTLSServer) error: %v", err)
		}
		if gotManifest.Version != "v2.0.0" || stagedPath != filepath.Join(stagingDir, StagedArtifactFilename) {
			t.Fatalf("DownloadAndStage(TLS) = (%+v, %q)", gotManifest, stagedPath)
		}

		relStaging := filepath.Join(t.TempDir(), "tls-rel-staging")
		gotRel, relPath, err := CheckAndStageRelease(t.Context(), Config{
			ReleaseURL: tlsSrv.URL + "/releases/latest",
			StagingDir: relStaging,
			Verifier:   verifier,
			Client:     tlsSrv.Client(),
		})
		if err != nil {
			t.Fatalf("CheckAndStageRelease(httptest.NewTLSServer) error: %v", err)
		}
		if gotRel.Version != "v2.0.0" || relPath != filepath.Join(relStaging, StagedArtifactFilename) {
			t.Fatalf("CheckAndStageRelease(TLS) = (%+v, %q)", gotRel, relPath)
		}
	})

	t.Run("dual_stack_dial_fallback_and_ip_validation", func(t *testing.T) {
		t.Parallel()

		v6Addr := netip.MustParseAddr("2001:4860:4860::8888")
		v4Addr := netip.MustParseAddr("1.1.1.1")
		nat64Meta := netip.MustParseAddr("64:ff9b::169.254.169.254")

		// 1. Falls back from unreachable IPv6 (ips[0]) to reachable IPv4 (ips[1]).
		var dialed []string
		tr := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				if addr == "[2001:4860:4860::8888]:443" {
					return nil, errors.New("network is unreachable")
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}, false, 0, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{v6Addr, v4Addr}, nil
		})
		conn, err := tr.DialContext(t.Context(), "tcp", "dualstack.example.com:443")
		if err != nil {
			t.Fatalf("DialContext(dual-stack fallback) unexpected error: %v", err)
		}
		_ = conn.Close()
		if len(dialed) != 2 || dialed[0] != "[2001:4860:4860::8888]:443" || dialed[1] != "1.1.1.1:443" {
			t.Fatalf("DialContext(dual-stack fallback) dialed = %v, want [v6, v4]", dialed)
		}

		// 2. Returns last dial error when all resolved IPs fail.
		errV6 := errors.New("v6 unreachable")
		errV4 := errors.New("v4 connection refused")
		trAllFail := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, addr string) (net.Conn, error) {
				if addr == "[2001:4860:4860::8888]:443" {
					return nil, errV6
				}
				return nil, errV4
			},
		}, false, 0, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{v6Addr, v4Addr}, nil
		})
		if _, err := trAllFail.DialContext(t.Context(), "tcp", "dualstack.example.com:443"); !errors.Is(err, errV4) {
			t.Fatalf("DialContext(all fail) error = %v, want %v", err, errV4)
		}

		// 3. Respects ctx cancellation between dial attempts.
		cancelCtx, cancel := context.WithCancel(t.Context())
		var cancelDials int
		trCancel := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, _ string) (net.Conn, error) {
				cancelDials++
				cancel()
				return nil, errV6
			},
		}, false, 0, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{v6Addr, v4Addr}, nil
		})
		if _, err := trCancel.DialContext(cancelCtx, "tcp", "dualstack.example.com:443"); !errors.Is(err, context.Canceled) {
			t.Fatalf("DialContext(canceled) error = %v, want %v", err, context.Canceled)
		}
		if cancelDials != 1 {
			t.Fatalf("DialContext(canceled) attempted %d dials, want 1", cancelDials)
		}

		// 4. Rejects before dialing ANY IP when a secondary resolved IP is disallowed.
		var blockedDials int
		trBlocked := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, _ string) (net.Conn, error) {
				blockedDials++
				return nil, errors.New("must not dial")
			},
		}, false, 0, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{v6Addr, nat64Meta}, nil
		})
		if _, err := trBlocked.DialContext(t.Context(), "tcp", "dualstack.example.com:443"); !errors.Is(err, ErrDisallowedURL) {
			t.Fatalf("DialContext(mixed disallowed IP) error = %v, want %v", err, ErrDisallowedURL)
		}
		if blockedDials != 0 {
			t.Fatalf("DialContext(mixed disallowed IP) attempted %d dials, want 0", blockedDials)
		}

		// 5. SYN-blackholed ips[0] gets a bounded per-attempt timeout and fails
		// over promptly to ips[1] before the overall request deadline expires.
		overallCtx, overallCancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer overallCancel()
		overallDeadline, _ := overallCtx.Deadline()

		var (
			stalledDialed     []string
			v6AttemptDeadline time.Time
			v6HadDeadline     bool
		)
		trStalled := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(dialCtx context.Context, _ string, addr string) (net.Conn, error) {
				stalledDialed = append(stalledDialed, addr)
				if addr == "[2001:4860:4860::8888]:443" {
					v6AttemptDeadline, v6HadDeadline = dialCtx.Deadline()
					<-dialCtx.Done()
					return nil, dialCtx.Err()
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}, false, 0, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{v6Addr, v4Addr}, nil
		})
		stalledConn, err := trStalled.DialContext(overallCtx, "tcp", "dualstack.example.com:443")
		if err != nil {
			t.Fatalf("DialContext(stalled ips[0] failover) unexpected error: %v", err)
		}
		_ = stalledConn.Close()
		if overallCtx.Err() != nil {
			t.Fatalf("overall context expired during failover: %v", overallCtx.Err())
		}
		if !v6HadDeadline || !v6AttemptDeadline.Before(overallDeadline) {
			t.Errorf("ips[0] attempt deadline = (%v, ok=%v), want strictly before overall deadline %v", v6AttemptDeadline, v6HadDeadline, overallDeadline)
		}
		if len(stalledDialed) != 2 || stalledDialed[0] != "[2001:4860:4860::8888]:443" || stalledDialed[1] != "1.1.1.1:443" {
			t.Fatalf("DialContext(stalled ips[0] failover) dialed = %v, want [v6, v4]", stalledDialed)
		}

		// 6. Verify dialAttemptTimeout clamping across deadline regimes.
		if got := dialAttemptTimeout(context.Background(), 2); got != defaultDialAttemptTimeout {
			t.Errorf("dialAttemptTimeout(no deadline) = %v, want %v", got, defaultDialAttemptTimeout)
		}
		ctx30s, cancel30s := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel30s()
		if got := dialAttemptTimeout(ctx30s, 2); got != maxDialAttemptTimeout {
			t.Errorf("dialAttemptTimeout(30s, 2 IPs) = %v, want cap %v", got, maxDialAttemptTimeout)
		}
		if got := dialAttemptTimeout(ctx30s, 20); got != minDialAttemptTimeout {
			t.Errorf("dialAttemptTimeout(30s, 20 IPs) = %v, want floor %v", got, minDialAttemptTimeout)
		}
		ctx500ms, cancel500ms := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel500ms()
		if got := dialAttemptTimeout(ctx500ms, 2); got <= 0 || got > 300*time.Millisecond {
			t.Errorf("dialAttemptTimeout(500ms, 2 IPs) = %v, want in (0, 300ms]", got)
		}

		// 7. Detached ctx without deadline (simulating net/http.Transport's
		// context.WithoutCancel) caps 20 stalled IPs to maxDialIPs and bounds
		// total elapsed time strictly by totalDialBudget.
		twentyIPs := make([]netip.Addr, 20)
		for i := range twentyIPs {
			twentyIPs[i] = netip.AddrFrom4([4]byte{1, 1, 1, byte(1 + i)})
		}
		var stalledAttempts atomic.Int32
		const budget = 320 * time.Millisecond
		trTwentyStalled := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(dialCtx context.Context, _ string, _ string) (net.Conn, error) {
				stalledAttempts.Add(1)
				if _, ok := dialCtx.Deadline(); !ok {
					return nil, errors.New("expected bounded dialCtx deadline")
				}
				<-dialCtx.Done()
				return nil, dialCtx.Err()
			},
		}, false, budget, func(lookupCtx context.Context, _, _ string) ([]netip.Addr, error) {
			if _, ok := lookupCtx.Deadline(); !ok {
				return nil, errors.New("expected bounded lookupCtx deadline")
			}
			return twentyIPs, nil
		})
		start := time.Now()
		_, err = trTwentyStalled.DialContext(context.Background(), "tcp", "many.example.com:443")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext(20 stalled IPs, no ctx deadline) error = %v, want %v", err, context.DeadlineExceeded)
		}
		if got := int(stalledAttempts.Load()); got == 0 || got > maxDialIPs {
			t.Errorf("DialContext(20 stalled IPs) attempted %d dials, want in [1, %d]", got, maxDialIPs)
		}
		if elapsed > budget+500*time.Millisecond {
			t.Errorf("DialContext(20 stalled IPs) elapsed %v, want bounded near %v", elapsed, budget)
		}

		// 8. Disallowed IP past maxDialIPs (index 15 of 20) still fails closed
		// before dialing any IP.
		twentyWithLateBad := append([]netip.Addr(nil), twentyIPs...)
		twentyWithLateBad[15] = netip.MustParseAddr("5f00::1")
		var lateBadDials atomic.Int32
		trLateBad := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(_ context.Context, _ string, _ string) (net.Conn, error) {
				lateBadDials.Add(1)
				return nil, errors.New("must not dial")
			},
		}, false, budget, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return twentyWithLateBad, nil
		})
		if _, err := trLateBad.DialContext(context.Background(), "tcp", "latebad.example.com:443"); !errors.Is(err, ErrDisallowedURL) {
			t.Fatalf("DialContext(disallowed IP at index 15) error = %v, want %v", err, ErrDisallowedURL)
		}
		if got := lateBadDials.Load(); got != 0 {
			t.Errorf("DialContext(disallowed IP at index 15) dialed %d times, want 0", got)
		}

		// 9. Fast failover from stalled ips[0] to reachable ips[1] even when ctx
		// has no deadline (simulating net/http.Transport's WithoutCancel).
		var noDeadlineDialed []string
		trNoDeadlineFailover := newSafeTransportWithLookup(&http.Transport{
			DialContext: func(dialCtx context.Context, _ string, addr string) (net.Conn, error) {
				noDeadlineDialed = append(noDeadlineDialed, addr)
				if addr == "[2606:4700:4700::1111]:443" {
					<-dialCtx.Done()
					return nil, dialCtx.Err()
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		}, false, 400*time.Millisecond, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111"), v4Addr}, nil
		})
		failoverStart := time.Now()
		failoverConn, err := trNoDeadlineFailover.DialContext(context.Background(), "tcp", "dualstack.example.com:443")
		failoverElapsed := time.Since(failoverStart)
		if err != nil {
			t.Fatalf("DialContext(no-deadline failover) unexpected error: %v", err)
		}
		_ = failoverConn.Close()
		if len(noDeadlineDialed) != 2 || noDeadlineDialed[0] != "[2606:4700:4700::1111]:443" || noDeadlineDialed[1] != "1.1.1.1:443" {
			t.Fatalf("DialContext(no-deadline failover) dialed = %v, want [2606:4700:4700::1111, 1.1.1.1]", noDeadlineDialed)
		}
		if failoverElapsed > 800*time.Millisecond {
			t.Errorf("DialContext(no-deadline failover) elapsed %v, want fast failover under 400ms budget", failoverElapsed)
		}
	})

	t.Run("configured_client_zero_timeout_inherits_default", func(t *testing.T) {
		t.Parallel()

		const defaultTimeout = 42 * time.Second
		zeroTimeoutClient := &http.Client{}
		safeFromZero := newSafeHTTPClient(zeroTimeoutClient, httpsBase, defaultTimeout)
		if safeFromZero.Timeout != defaultTimeout {
			t.Errorf("newSafeHTTPClient(Timeout=0).Timeout = %v, want %v", safeFromZero.Timeout, defaultTimeout)
		}
		if zeroTimeoutClient.Timeout != 0 {
			t.Errorf("caller http.Client.Timeout mutated to %v, want 0", zeroTimeoutClient.Timeout)
		}

		customTimeoutClient := &http.Client{Timeout: 7 * time.Second}
		safeFromCustom := newSafeHTTPClient(customTimeoutClient, httpsBase, defaultTimeout)
		if safeFromCustom.Timeout != 7*time.Second {
			t.Errorf("newSafeHTTPClient(Timeout=7s).Timeout = %v, want 7s", safeFromCustom.Timeout)
		}
	})
}

type countingReader struct {
	r     io.Reader
	count int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.count += int64(n)
	return n, err
}

func TestManifestSizeBytesCapAndCheckedAntiRollback(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("ota-cap-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}

	artifact := bytes.Repeat([]byte("A"), 1024)
	manifest, err := SignReleaseManifest(signer, "v1.5.0", "rcn_os_update.img.gz", artifact)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}

	// VerifyReleaseManifestReader stops strictly at manifest.SizeBytes+1 (NOT MaxArtifactBytes).
	cr := &countingReader{r: &repeatingByteReader{pattern: 'A', remaining: 10 << 20}}
	err = VerifyReleaseManifestReader(verifier, manifest, cr)
	if !errors.Is(err, ErrArtifactTooLarge) || !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("VerifyReleaseManifestReader(over manifest.SizeBytes) error = %v, want ErrArtifactTooLarge+ErrSizeMismatch", err)
	}
	if cr.count != manifest.SizeBytes+1 {
		t.Errorf("VerifyReleaseManifestReader read %d bytes, want exactly %d (manifest.SizeBytes+1)", cr.count, manifest.SizeBytes+1)
	}

	// DownloadAndStageChecked enforces anti-rollback and expectedArtifactName BEFORE fetching artifact.
	var artifactHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(manifestJSON)
	})
	mux.HandleFunc("/artifact.bin", func(w http.ResponseWriter, r *http.Request) {
		artifactHits.Add(1)
		_, _ = w.Write(artifact)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	stagingDir := filepath.Join(t.TempDir(), "staging")
	if _, _, err := DownloadAndStageChecked(
		t.Context(), srv.Client(), verifier,
		srv.URL+"/manifest.json", srv.URL+"/artifact.bin",
		stagingDir, "v2.0.0", "rcn_os_update.img.gz",
	); !errors.Is(err, ErrVersionRollback) {
		t.Errorf("DownloadAndStageChecked(downgrade) error = %v, want %v", err, ErrVersionRollback)
	}
	if _, _, err := DownloadAndStageChecked(
		t.Context(), srv.Client(), verifier,
		srv.URL+"/manifest.json", srv.URL+"/artifact.bin",
		stagingDir, "v1.0.0", "other.img.gz",
	); !errors.Is(err, ErrArtifactNameMismatch) {
		t.Errorf("DownloadAndStageChecked(wrong artifact name) error = %v, want %v", err, ErrArtifactNameMismatch)
	}
	if artifactHits.Load() != 0 {
		t.Errorf("artifact downloaded %d times despite rollback/name rejection, want 0", artifactHits.Load())
	}
	assertEmptyDir(t, stagingDir)
}
