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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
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
