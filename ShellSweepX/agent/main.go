// SPDX-License-Identifier: Apache-2.0
// ShellSweepX native local scanner proof of concept.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxFile = 10 * 1024 * 1024
const maxEntries = 100000
const maxFindings = 10000
const maxReadBytes = 1024 * 1024 * 1024

type condition struct {
	Operation string  `json:"operation"`
	Value     float64 `json:"value"`
}

type config struct {
	Directories []string               `json:"directory_paths"`
	Exclude     []string               `json:"exclude_paths"`
	Extensions  map[string][]condition `json:"file_extensions"`
	Ignore      []string               `json:"ignore_hashes"`
}

type finding struct {
	FilePath       string  `json:"FilePath"`
	Hash           string  `json:"Hash"`
	LastModified   string  `json:"LastModified"`
	FileSize       int64   `json:"FileSize"`
	Entropy        float64 `json:"Entropy"`
	AnalysisStatus string  `json:"AnalysisStatus"`
}

type report struct {
	Results   []finding `json:"results"`
	Checked   int       `json:"files_checked"`
	Skipped   int       `json:"files_skipped"`
	Errors    int       `json:"errors"`
	Partial   bool      `json:"partial"`
	ReadBytes int64     `json:"bytes_read"`
}

func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var frequency [256]int
	for _, v := range data {
		frequency[v]++
	}
	h := 0.0
	for _, n := range frequency {
		if n > 0 {
			p := float64(n) / float64(len(data))
			h -= p * math.Log2(p)
		}
	}
	return h
}

func matches(h float64, rules []condition) bool {
	for _, r := range rules {
		if (r.Operation == "gt" && h > r.Value) || (r.Operation == "lt" && h < r.Value) || (r.Operation == "eq" && h == r.Value) {
			return true
		}
	}
	return false
}

// Local policy can only name the explicitly chosen root. Exclusions are
// root-relative, never interpreted as absolute or parent paths.
func validate(c *config, root string) error {
	if len(c.Directories) > 1 {
		return errors.New("one explicit local root per scan")
	}
	if len(c.Directories) == 1 {
		p, err := filepath.Abs(c.Directories[0])
		if err != nil || p != root {
			return errors.New("policy directory must equal explicit scan root")
		}
	}
	if len(c.Extensions) == 0 || len(c.Extensions) > 128 || len(c.Exclude) > 1024 || len(c.Ignore) > 10000 {
		return errors.New("invalid policy limits")
	}
	for _, p := range c.Exclude {
		if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\:") {
			return errors.New("exclusions must be slash-separated relative paths")
		}
	}
	extensions := make(map[string][]condition)
	for ext, rules := range c.Extensions {
		key := strings.ToLower(ext)
		if !strings.HasPrefix(key, ".") || len(key) < 2 || strings.ContainsAny(key, "/\\:") || len(rules) == 0 || len(rules) > 16 {
			return errors.New("invalid extension policy")
		}
		if _, exists := extensions[key]; exists {
			return errors.New("duplicate extension")
		}
		for _, r := range rules {
			if r.Operation != "gt" && r.Operation != "lt" && r.Operation != "eq" || math.IsNaN(r.Value) || math.IsInf(r.Value, 0) || r.Value < 0 || r.Value > 8 {
				return errors.New("invalid entropy condition")
			}
		}
		extensions[key] = rules
	}
	c.Extensions = extensions
	for i, h := range c.Ignore {
		b, e := hex.DecodeString(h)
		if e != nil || len(b) != 32 {
			return errors.New("invalid ignored SHA-256")
		}
		c.Ignore[i] = strings.ToLower(h)
	}
	return nil
}

func excluded(name string, list []string) bool {
	// Case-insensitive exclusion is intentionally conservative on all OSes.
	name = strings.ToLower(name)
	for _, p := range list {
		p = strings.ToLower(p)
		if name == p || strings.HasPrefix(name, p+"/") {
			return true
		}
	}
	return false
}

func localRoot(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return "", errors.New("explicit absolute web root required")
	}
	p := filepath.Clean(path)
	if filepath.Dir(p) == p || strings.HasPrefix(p, "\\\\") || strings.HasPrefix(p, "//") {
		return "", errors.New("filesystem roots and UNC paths are not permitted")
	}
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("root must be a real directory")
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	if resolved != p {
		return "", errors.New("root may not traverse a symbolic link")
	}
	return p, nil
}

func scan(ctx context.Context, path string, c config) (report, error) {
	out := report{Results: []finding{}}
	p, err := localRoot(path)
	if err != nil {
		return out, err
	}
	if err = validate(&c, p); err != nil {
		return out, err
	}
	root, err := os.OpenRoot(p)
	if err != nil {
		return out, err
	}
	defer root.Close()
	entries := 0
	ignore := map[string]bool{}
	for _, h := range c.Ignore {
		ignore[h] = true
	}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		entries++
		if entries > maxEntries || len(out.Results) >= maxFindings || out.ReadBytes >= maxReadBytes {
			return errors.New("scan budget reached")
		}
		if walkErr != nil {
			out.Errors++
			return nil
		}
		if name == "." {
			return nil
		}
		if excluded(name, c.Exclude) {
			out.Skipped++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			out.Skipped++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rules := c.Extensions[strings.ToLower(filepath.Ext(name))]
		if len(rules) == 0 || !d.Type().IsRegular() {
			out.Skipped++
			return nil
		}
		info, e := d.Info()
		if e != nil {
			out.Errors++
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() > maxFile || info.Size() < 0 {
			out.Skipped++
			return nil
		}
		if info.Size() > maxReadBytes-out.ReadBytes {
			return errors.New("scan byte budget reached")
		}
		f, e := root.Open(filepath.FromSlash(name))
		if e != nil {
			out.Errors++
			return nil
		}
		before, e := f.Stat()
		if e != nil || !before.Mode().IsRegular() || !os.SameFile(info, before) || before.Size() != info.Size() || !before.ModTime().Equal(info.ModTime()) {
			f.Close()
			out.Errors++
			return nil
		}
		limit := int64(maxFile) + 1
		if remain := maxReadBytes - out.ReadBytes; remain < limit {
			limit = remain
		}
		data, e := io.ReadAll(io.LimitReader(f, limit))
		out.ReadBytes += int64(len(data))
		after, e2 := f.Stat()
		f.Close()
		if e != nil || e2 != nil || int64(len(data)) != before.Size() || len(data) > maxFile || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			out.Errors++
			return nil
		}
		out.Checked++
		h := entropy(data)
		if !matches(h, rules) {
			return nil
		}
		digest := sha256.Sum256(data)
		hash := hex.EncodeToString(digest[:])
		if ignore[hash] {
			out.Skipped++
			return nil
		}
		out.Results = append(out.Results, finding{FilePath: name, Hash: hash, LastModified: before.ModTime().UTC().Format(time.RFC3339Nano), FileSize: before.Size(), Entropy: h, AnalysisStatus: "not_analyzed"})
		return nil
	})
	if err != nil || out.Errors > 0 {
		out.Partial = true
	}
	return out, err
}

func readConfig(path string) (config, error) {
	var c config
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if e != nil {
		return c, e
	}
	if len(b) > 1024*1024 {
		return c, errors.New("policy exceeds 1 MiB")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&c); e != nil {
		return c, e
	}
	var extra any
	if e = dec.Decode(&extra); e != io.EOF {
		return c, errors.New("trailing policy data")
	}
	return c, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "submit-reviewed" {
		return runSubmit(args[1:], stdout, stderr)
	}
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "shellsweep-agent 0.1.0-poc")
		return 0
	}
	if len(args) == 0 || (args[0] != "scan" && args[0] != "validate-config") {
		fmt.Fprintln(stderr, "usage: shellsweep-agent scan|validate-config|submit-reviewed -root ABSOLUTE_WEB_ROOT -config policy.json")
		return 2
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "explicit absolute local web root")
	cfg := flags.String("config", "", "local JSON policy")
	server := flags.String("server", "", "explicit authorized HTTPS origin (metadata-only submission)")
	agentID := flags.String("agent-id", "", "enrolled native agent ID")
	computerName := flags.String("computer-name", "", "administrator supplied computer name")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *cfg == "" {
		return 2
	}
	p, e := localRoot(*root)
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	c, e := readConfig(*cfg)
	if e == nil {
		e = validate(&c, p)
	}
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	if *server != "" {
		if _, e = verifyReportConfig(*server, *agentID, *computerName, os.Getenv("SHELLSWEEP_NATIVE_TOKEN")); e != nil {
			fmt.Fprintln(stderr, e)
			return 2
		}
	} else if *agentID != "" || *computerName != "" {
		fmt.Fprintln(stderr, "server origin is required for enrollment options")
		return 2
	}
	if args[0] == "validate-config" {
		fmt.Fprintln(stdout, "configuration valid")
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, e := scan(ctx, p, c)
	if err := json.NewEncoder(stdout).Encode(r); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if e != nil {
		fmt.Fprintln(stderr, e)
	}
	if r.Partial || e != nil {
		return 1
	}
	if *server != "" {
		reportCtx, reportCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer reportCancel()
		if e = sendMetadata(reportCtx, safeClient(), *server, *agentID, *computerName, os.Getenv("SHELLSWEEP_NATIVE_TOKEN"), r); e != nil {
			fmt.Fprintln(stderr, e)
			return 1
		}
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
