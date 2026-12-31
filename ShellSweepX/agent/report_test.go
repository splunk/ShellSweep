// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetadataTLSContract(t *testing.T) {
	token := strings.Repeat("x", 32)
	hits := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-ShellSweep-Mode") != wireMode || r.Method != "POST" {
			t.Error("invalid request headers")
			w.WriteHeader(401)
			return
		}
		var b struct {
			AgentID      string           `json:"agent_id"`
			ComputerName string           `json:"computer_name"`
			Results      []map[string]any `json:"results"`
		}
		if e := json.NewDecoder(r.Body).Decode(&b); e != nil || b.AgentID != "native-fixture" || b.ComputerName != "fixture-host" {
			t.Error("invalid body", e)
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/api/agent_checkin":
			json.NewEncoder(w).Encode(acknowledgement{Mode: wireMode, CheckedIn: true})
		case "/api/agent_results":
			for _, f := range b.Results {
				if _, ok := f["Content"]; ok || f["AnalysisStatus"] != "not_analyzed" {
					t.Error("unexpected payload")
				}
			}
			json.NewEncoder(w).Encode(acknowledgement{Mode: wireMode, Accepted: len(b.Results)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	// Explicit trust for this disposable test TLS certificate; production
	// uses the platform trust store and cannot opt out of verification.
	r := report{Results: []finding{{FilePath: "fixture.html", AnalysisStatus: "not_analyzed"}}}
	if e := sendMetadata(context.Background(), server.Client(), server.URL, "native-fixture", "fixture-host", token, r); e != nil || hits != 2 {
		t.Fatal(e, hits)
	}
	if e := sendMetadata(context.Background(), safeClient(), server.URL, "native-fixture", "fixture-host", token, r); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	if e := sendMetadata(context.Background(), server.Client(), strings.Replace(server.URL, "https:", "http:", 1), "native-fixture", "fixture-host", token, r); e == nil {
		t.Fatal("plain HTTP accepted")
	}
	r.Partial = true
	if e := sendMetadata(context.Background(), server.Client(), server.URL, "native-fixture", "fixture-host", token, r); e == nil {
		t.Fatal("partial report accepted")
	}
}
func TestLegacyResponseDoesNotTriggerFallback(t *testing.T) {
	hits := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		json.NewEncoder(w).Encode(map[string]string{"message": "Check-in recorded"})
	}))
	defer server.Close()
	r := report{Results: []finding{{FilePath: "fixture.html", AnalysisStatus: "not_analyzed"}}}
	if e := sendMetadata(context.Background(), server.Client(), server.URL, "native-fixture", "fixture-host", strings.Repeat("x", 32), r); e == nil || hits != 1 {
		t.Fatal("legacy response not rejected", e, hits)
	}
}
