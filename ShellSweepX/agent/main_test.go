// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func rootDir(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func write(t *testing.T, p string, data []byte) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
}
func policy() config {
	return config{Extensions: map[string][]condition{".HTML": {{Operation: "gt", Value: 7}}}, Exclude: []string{"ignore"}}
}
func synthetic() []byte {
	b := make([]byte, 256)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func TestEntropy(t *testing.T) {
	if entropy(nil) != 0 || entropy([]byte("aaaa")) != 0 || entropy(synthetic()) != 8 {
		t.Fatal("incorrect entropy")
	}
	if !matches(8, []condition{{Operation: "gt", Value: 7}}) || matches(7, []condition{{Operation: "gt", Value: 7}}) {
		t.Fatal("threshold semantics")
	}
}
func TestScopedMetadata(t *testing.T) {
	dir := rootDir(t)
	outside := rootDir(t)
	data := synthetic()
	write(t, filepath.Join(dir, "fixture.HTML"), data)
	write(t, filepath.Join(dir, "plain.html"), []byte("hello"))
	write(t, filepath.Join(dir, "ignore", "inside.html"), data)
	write(t, filepath.Join(dir, "ignore-other", "keep.html"), data)
	write(t, filepath.Join(dir, "image.bin"), data)
	write(t, filepath.Join(outside, "outside.html"), data)
	if e := os.Symlink(outside, filepath.Join(dir, "outside")); e != nil {
		t.Log("symlink unavailable on this host")
	}
	r, e := scan(context.Background(), dir, policy())
	if e != nil || r.Partial || len(r.Results) != 2 {
		t.Fatalf("bad report: %+v %v", r, e)
	}
	h := sha256.Sum256(data)
	for _, f := range r.Results {
		if f.Hash != hex.EncodeToString(h[:]) || f.AnalysisStatus != "not_analyzed" {
			t.Fatalf("bad result: %+v", f)
		}
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("Content")) || bytes.Contains(b, []byte(outside)) {
		t.Fatal("metadata report contains content or outside path")
	}
}
func TestIgnoreAndInvalid(t *testing.T) {
	dir := rootDir(t)
	data := synthetic()
	write(t, filepath.Join(dir, "fixture.html"), data)
	c := policy()
	d := sha256.Sum256(data)
	c.Ignore = []string{hex.EncodeToString(d[:])}
	r, e := scan(context.Background(), dir, c)
	if e != nil || len(r.Results) != 0 {
		t.Fatal(r, e)
	}
	c = policy()
	c.Directories = []string{rootDir(t)}
	if _, e = scan(context.Background(), dir, c); e == nil {
		t.Fatal("policy escaped local root")
	}
	c = policy()
	c.Exclude = []string{"../outside"}
	if _, e = scan(context.Background(), dir, c); e == nil {
		t.Fatal("accepted invalid exclusion")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e = scan(ctx, dir, policy())
	if e == nil || !r.Partial {
		t.Fatal("cancellation not surfaced")
	}
}
func TestCLIContract(t *testing.T) {
	dir := rootDir(t)
	web := filepath.Join(dir, "web")
	write(t, filepath.Join(web, "fixture.html"), synthetic())
	cfg := filepath.Join(dir, "policy.json")
	b, _ := json.Marshal(policy())
	write(t, cfg, b)
	var out, errout bytes.Buffer
	if code := run([]string{"scan", "-root", web, "-config", cfg}, &out, &errout); code != 0 {
		t.Fatal(code, errout.String())
	}
	var wire struct {
		Results []map[string]json.RawMessage `json:"results"`
	}
	if e := json.Unmarshal(out.Bytes(), &wire); e != nil || len(wire.Results) != 1 {
		t.Fatal(out.String(), e)
	}
	for _, k := range []string{"FilePath", "Hash", "LastModified", "FileSize", "Entropy", "AnalysisStatus"} {
		if _, ok := wire.Results[0][k]; !ok {
			t.Fatal("missing key", k)
		}
	}
	if _, ok := wire.Results[0]["Content"]; ok {
		t.Fatal("content must never be included")
	}
}

func TestOversizedAndEmpty(t *testing.T) {
	dir := rootDir(t)
	write(t, filepath.Join(dir, "empty.html"), nil)
	p := filepath.Join(dir, "large.html")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(maxFile + 1); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Close()
	c := config{Extensions: map[string][]condition{".html": {{Operation: "eq", Value: 0}}}}
	r, e := scan(context.Background(), dir, c)
	if e != nil || r.Partial || r.Checked != 1 || r.Skipped != 1 || len(r.Results) != 1 || r.Results[0].FileSize != 0 {
		t.Fatalf("unexpected report: %+v %v", r, e)
	}
}

func TestConfigStrictness(t *testing.T) {
	dir := rootDir(t)
	p := filepath.Join(dir, "policy.json")
	for _, data := range []string{`{"file_extensions":{".html":[{"operation":"gt","value":2}]},"unexpected":true}`, `{}{}`} {
		write(t, p, []byte(data))
		if _, e := readConfig(p); e == nil {
			t.Fatal("accepted malformed policy")
		}
	}
}
