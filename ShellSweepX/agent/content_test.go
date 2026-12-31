// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedContentOnlyExactCandidate(t *testing.T) {
	d := rootDir(t)
	web := filepath.Join(d, "web")
	data := []byte("<html>synthetic fixture</html>")
	path := filepath.Join(web, "index.html")
	write(t, path, data)
	c := config{Extensions: map[string][]condition{".html": {{Operation: "gt", Value: 0}}}}
	r, e := scan(context.Background(), web, c)
	if e != nil || len(r.Results) != 1 {
		t.Fatal(e, r)
	}
	reportFile := filepath.Join(d, "review.json")
	blob, _ := json.Marshal(r)
	write(t, reportFile, blob)
	f, e := candidateFromReport(reportFile, "index.html", r.Results[0].Hash)
	if e != nil {
		t.Fatal(e)
	}
	body, e := readReviewed(web, "index.html", f)
	if e != nil || !bytes.Equal(body, data) {
		t.Fatal("review read failed", e)
	}
	if _, e = candidateFromReport(reportFile, "other.html", f.Hash); e == nil {
		t.Fatal("unreviewed path accepted")
	}
	if _, e = readReviewed(web, "../outside.html", f); e == nil {
		t.Fatal("outside path accepted")
	}
	write(t, path, []byte("<html>modified synthetic</html>"))
	if _, e = readReviewed(web, "index.html", f); e == nil {
		t.Fatal("modified candidate accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(d, "outside.html")
	write(t, outside, data)
	if e = os.Symlink(outside, path); e == nil {
		if _, e = readReviewed(web, "index.html", f); e == nil {
			t.Fatal("symlink accepted")
		}
	}
}
func TestReviewedContentTLSContract(t *testing.T) {
	d := rootDir(t)
	data := []byte("<html>synthetic fixture</html>")
	write(t, filepath.Join(d, "index.html"), data)
	r, e := scan(context.Background(), d, config{Extensions: map[string][]condition{".html": {{Operation: "gt", Value: 0}}}})
	if e != nil || len(r.Results) != 1 {
		t.Fatal(e)
	}
	f := r.Results[0]
	token := strings.Repeat("x", 32)
	hits := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != "POST" || r.URL.Path != "/api/agent_results" || r.Header.Get("X-ShellSweep-Mode") != contentMode || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("incorrect contract")
			w.WriteHeader(400)
			return
		}
		var b reviewedSubmission
		if e := json.NewDecoder(r.Body).Decode(&b); e != nil || len(b.Results) != 1 || !bytes.Equal(b.Results[0].Content, data) || b.Results[0].Hash != f.Hash {
			t.Error("incorrect payload", e)
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"mode": contentMode, "accepted": 1, "sha256": f.Hash, "analysis_status": "analyzed"})
	}))
	defer server.Close()
	if e = submitReviewed(context.Background(), server.Client(), server.URL, "native-fixture", "fixture-host", token, f, data); e != nil || hits != 1 {
		t.Fatal(e, hits)
	}
	if e = submitReviewed(context.Background(), safeClient(), server.URL, "native-fixture", "fixture-host", token, f, data); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	t.Setenv("SHELLSWEEP_NATIVE_TOKEN", token)
	var out, errout bytes.Buffer
	if code := run([]string{"submit-reviewed", "-root", d, "-server", server.URL, "-agent-id", "native-fixture", "-computer-name", "fixture-host", "-path", "index.html", "-sha256", f.Hash}, &out, &errout); code != 2 || hits != 1 {
		t.Fatal("unconfirmed submission accepted", code, hits)
	}
}
