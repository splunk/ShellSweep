// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const wireMode = "metadata-v1"
const maxWireBody = 256 * 1024

var nativeID = regexp.MustCompile("^native-[A-Za-z0-9_-]{1,64}$")

type submission struct {
	AgentID      string     `json:"agent_id"`
	ComputerName string     `json:"computer_name"`
	Results      *[]finding `json:"results,omitempty"`
}
type acknowledgement struct {
	Mode      string `json:"mode"`
	CheckedIn bool   `json:"checked_in"`
	Accepted  int    `json:"accepted"`
}

func reportURL(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("explicit HTTPS server origin required")
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}
func safeClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return &http.Client{Timeout: 15 * time.Second, Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func postMetadata(ctx context.Context, client *http.Client, server, route, token string, body submission) (acknowledgement, error) {
	var ack acknowledgement
	payload, e := json.Marshal(body)
	if e != nil {
		return ack, e
	}
	if len(payload) > maxWireBody {
		return ack, errors.New("metadata batch exceeds size limit")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, server+route, bytes.NewReader(payload))
	if e != nil {
		return ack, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-ShellSweep-Mode", wireMode)
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		return ack, errors.New("metadata delivery failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ack, fmt.Errorf("metadata server returned HTTP %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil || len(b) > 4096 {
		return ack, errors.New("invalid acknowledgement")
	}
	if e = json.Unmarshal(b, &ack); e != nil || ack.Mode != wireMode {
		return ack, errors.New("server does not acknowledge native metadata protocol")
	}
	return ack, nil
}
func verifyReportConfig(server, id, name, token string) (string, error) {
	server, e := reportURL(server)
	if e != nil {
		return "", e
	}
	if !nativeID.MatchString(id) || len(name) == 0 || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") || len(token) < 32 || len(token) > 512 || strings.ContainsAny(token, "\r\n\x00") {
		return "", errors.New("native ID, computer name and enrollment token required")
	}
	return server, nil
}
func sendMetadata(ctx context.Context, client *http.Client, server, id, name, token string, r report) error {
	server, e := verifyReportConfig(server, id, name, token)
	if e != nil {
		return e
	}
	if r.Partial {
		return errors.New("partial scans are not submitted")
	}
	ack, e := postMetadata(ctx, client, server, "/api/agent_checkin", token, submission{AgentID: id, ComputerName: name})
	if e != nil {
		return e
	}
	if !ack.CheckedIn {
		return errors.New("check-in not acknowledged")
	}
	for start := 0; start < len(r.Results); {
		end := start + 100
		if end > len(r.Results) {
			end = len(r.Results)
		}
		batch := r.Results[start:end]
		ack, e = postMetadata(ctx, client, server, "/api/agent_results", token, submission{AgentID: id, ComputerName: name, Results: &batch})
		if e != nil {
			return e
		}
		if ack.Accepted != len(batch) {
			return errors.New("result batch not fully acknowledged")
		}
		start = end
	}
	return nil
}
