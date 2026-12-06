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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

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
