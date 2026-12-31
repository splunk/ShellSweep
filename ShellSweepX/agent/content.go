// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const maxContent = 1024 * 1024
const contentMode = "content-v1"

type reviewedSubmission struct {
	AgentID      string            `json:"agent_id"`
	ComputerName string            `json:"computer_name"`
	Results      []reviewedContent `json:"results"`
}
type reviewedContent struct {
	finding
	Content []byte `json:"Content"`
}

// Only a local, explicitly selected, metadata-only candidate can be opened.
// Revalidate the file against the earlier report before transmitting anything.
func readReviewed(rootPath, relative string, f finding) ([]byte, error) {
	if !fs.ValidPath(relative) || relative == "." || strings.ContainsAny(relative, "\\:") || relative != f.FilePath || f.FileSize < 0 || f.FileSize > maxContent || f.AnalysisStatus != "not_analyzed" {
		return nil, errors.New("invalid reviewed candidate")
	}
	p, e := localRoot(rootPath)
	if e != nil {
		return nil, e
	}
	root, e := os.OpenRoot(p)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	// Refuse symbolic links anywhere on the explicit relative path.
	parts := strings.Split(relative, "/")
	for i := range parts {
		n := filepath.FromSlash(strings.Join(parts[:i+1], "/"))
		info, e := root.Lstat(n)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("candidate path no longer available")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, errors.New("candidate parent is not a directory")
		}
	}
	name := filepath.FromSlash(relative)
	prior, e := root.Lstat(name)
	if e != nil || !prior.Mode().IsRegular() || prior.Size() != f.FileSize || prior.ModTime().UTC().Format(time.RFC3339Nano) != f.LastModified {
		return nil, errors.New("candidate changed; rescan and review")
	}
	file, e := root.Open(name)
	if e != nil {
		return nil, e
	}
	defer file.Close()
	initial, e := file.Stat()
	if e != nil || !initial.Mode().IsRegular() || !os.SameFile(prior, initial) || initial.Size() != f.FileSize || !initial.ModTime().Equal(prior.ModTime()) {
		return nil, errors.New("candidate changed; rescan and review")
	}
	data, e := io.ReadAll(io.LimitReader(file, maxContent+1))
	if e != nil {
		return nil, e
	}
	after, e := file.Stat()
	if e != nil || !after.ModTime().Equal(initial.ModTime()) || after.Size() != initial.Size() || int64(len(data)) != f.FileSize || len(data) > maxContent {
		return nil, errors.New("candidate changed; rescan and review")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != f.Hash {
		return nil, errors.New("reviewed SHA-256 no longer matches")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("content review currently supports UTF-8 text only")
	}
	return data, nil
}

func candidateFromReport(reportPath, relative, hash string) (finding, error) {
	var selected finding
	if !fs.ValidPath(relative) || relative == "." || strings.ContainsAny(relative, "\\:") {
		return selected, errors.New("invalid root-relative path")
	}
	digest, e := hex.DecodeString(hash)
	if e != nil || len(digest) != 32 || strings.ToLower(hash) != hash {
		return selected, errors.New("exact lowercase SHA-256 required")
	}
	f, e := os.Open(reportPath)
	if e != nil {
		return selected, e
	}
	defer f.Close()
	stat, e := f.Stat()
	if e != nil || !stat.Mode().IsRegular() || stat.Size() > 32*1024*1024 {
		return selected, errors.New("report must be a bounded regular local file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 32*1024*1024+1))
	if e != nil || len(raw) > 32*1024*1024 {
		return selected, errors.New("report exceeds size limit")
	}
	var r report
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil || r.Partial || r.Errors != 0 || len(r.Results) > maxFindings {
		return selected, errors.New("complete, valid local metadata report required")
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		return selected, errors.New("trailing report data")
	}
	matches := 0
	for _, item := range r.Results {
		if item.FilePath == relative && item.Hash == hash && item.AnalysisStatus == "not_analyzed" {
			selected = item
			matches++
		}
	}
	if matches != 1 {
		return selected, errors.New("exactly one matching reviewed candidate required")
	}
	return selected, nil
}

func submitReviewed(ctx context.Context, client *http.Client, server, id, computer, token string, f finding, data []byte) error {
	server, e := verifyReportConfig(server, id, computer, token)
	if e != nil {
		return e
	}
	if len(data) > maxContent {
		return errors.New("reviewed content exceeds limit")
	}
	body, e := json.Marshal(reviewedSubmission{AgentID: id, ComputerName: computer, Results: []reviewedContent{{finding: f, Content: data}}})
	if e != nil {
		return e
	}
	if len(body) > 2*1024*1024 {
		return errors.New("reviewed payload exceeds limit")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, server+"/api/agent_results", bytes.NewReader(body))
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-ShellSweep-Mode", contentMode)
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		return errors.New("reviewed content delivery failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("content server returned HTTP %d", res.StatusCode)
	}
	ackBytes, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil || len(ackBytes) > 4096 {
		return errors.New("invalid content acknowledgement")
	}
	var ack struct {
		Mode           string `json:"mode"`
		Accepted       int    `json:"accepted"`
		Hash           string `json:"sha256"`
		AnalysisStatus string `json:"analysis_status"`
	}
	if e = json.Unmarshal(ackBytes, &ack); e != nil || ack.Mode != contentMode || ack.Accepted != 1 || ack.Hash != f.Hash || ack.AnalysisStatus != "analyzed" {
		return errors.New("server did not acknowledge the exact content analysis")
	}
	return nil
}

func runSubmit(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("submit-reviewed", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "approved absolute web root")
	reportPath := flags.String("report", "", "previous complete local metadata report")
	path := flags.String("path", "", "exact reviewed root-relative candidate path")
	hash := flags.String("sha256", "", "exact reviewed lowercase SHA-256")
	server := flags.String("server", "", "authorized HTTPS origin")
	id := flags.String("agent-id", "", "enrolled native ID")
	computer := flags.String("computer-name", "", "administrator supplied computer name")
	confirm := flags.String("confirm", "", "explicit confirmation: HTTPS_ORIGIN|RELATIVE_PATH|SHA256")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return 2
	}
	origin, e := verifyReportConfig(*server, *id, *computer, os.Getenv("SHELLSWEEP_NATIVE_TOKEN"))
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	if *confirm != origin+"|"+*path+"|"+*hash || *reportPath == "" || *path == "" || *hash == "" {
		fmt.Fprintln(stderr, "confirm the exact HTTPS origin, candidate path and SHA-256 before submission")
		return 2
	}
	f, e := candidateFromReport(*reportPath, *path, *hash)
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	data, e := readReviewed(*root, *path, f)
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if e = submitReviewed(ctx, safeClient(), origin, *id, *computer, os.Getenv("SHELLSWEEP_NATIVE_TOKEN"), f, data); e != nil {
		fmt.Fprintln(stderr, e)
		return 1
	}
	fmt.Fprintln(stdout, "Reviewed candidate content analysis acknowledged.")
	return 0
}
