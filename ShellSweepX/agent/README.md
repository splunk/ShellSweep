# Native ShellSweepX endpoint agent (preview)

This is a standalone, dependency-free Go 1.24 implementation for a single explicitly approved local web root. It does not start services, collect outside the root or automatically upload content. By default there is no network traffic; only an explicitly configured authenticated metadata report can be sent. Run as an identity with only read access to the approved directory. It emits metadata-only JSON to stdout; redirecting it to a file is an administrator decision. Entropy is candidate evidence, not a verdict. Existing scripts and legacy content analysis remain supported; the server adds authenticated native metadata and reviewed-content paths.

```
go build -o shellsweep-agent .
./shellsweep-agent validate-config -root /absolute/authorized/webroot -config policy.json
./shellsweep-agent scan -root /absolute/authorized/webroot -config policy.json
```

Windows: use a local absolute path such as a dedicated authorized test fixture directory. UNC paths and filesystem roots are prohibited. No roots or extension thresholds are implicit. JSON policy follows the upstream shape for extension conditions and ignored hashes, with one root matching the explicit CLI root and root-relative slash-separated exclusions. Whole-file byte Shannon entropy matches the Python agent; thresholds are not automatically changed. Files over 10 MiB are skipped. Each run is bounded: 100,000 entries, 10,000 findings, 1 GiB read, five-minute cancellation check between files. Errors/partial results exit nonzero; no checkpoint advancement. Local file paths in metadata are relative to the approved root.

The optional metadata-v1 extension uses the existing POST /api/agent_checkin and /api/agent_results routes. Content is deliberately absent. An upgraded server explicitly acknowledges the extension; older servers are rejected without fallback. Legacy content-bearing submissions remain supported by the existing analysis path for non-native IDs. Native metadata records are stored separately and the dashboard explicitly counts them as not analyzed. No remote commands, scheduling or privileged installer in this proof of concept. Reparse-point behavior, mount boundaries, path races and runtime Windows resource use require further native validation before production. Scope and filesystem permissions must be administrator-managed.

Original upstream: splunk/ShellSweep, commit b29a728796a5065ac36cd0f308b98faf99747925. This addition is Apache-2.0; retain upstream license and attribution. No upstream code, model or YARA assets copied into the module.

## Optional authorized metadata reporting (phase 2)

An administrator must configure a dedicated unguessable per-agent credential on their own TLS-protected server in the SHELLSWEEP_NATIVE_TOKENS environment variable as a JSON map keyed by enrolled native- IDs. Supply the corresponding credential to the agent through SHELLSWEEP_NATIVE_TOKEN using the deployment's protected environment or secret manager; never place credentials in source or shell history. The optional scan arguments are:

```
shellsweep-agent scan -root ABSOLUTE_APPROVED_WEBROOT -config policy.json -server https://AUTHORIZED-SERVER -agent-id native-fixture -computer-name fixture-host
```

Without -server, the report is local only. The server does not supply scan roots or commands. Normal platform TLS verification is mandatory, redirects and proxy environment forwarding are disabled. Results are bounded to 100 items and 256 KiB per request, explicitly metadata-only, relative paths and raw-byte SHA-256 included. Partial scans are not sent. Each acknowledged batch is transactionally persisted and exact repeated reports are deduplicated. No durable client queue or automatic retry exists yet; a failed submission returns nonzero, and an administrator can explicitly rerun. The metadata table is separate from findings and ML/YARA/AI analysis is never invoked. The native- ID namespace is reserved to prevent unauthenticated legacy impersonation. Existing non-native clients are unchanged. Deployment must enforce TLS at ingress, authentication for legacy/admin routes, request rate limits, web-root filesystem isolation and retention policy. A separately authorized, one-file content review mode is described below; normal scanning never sends content.

Validation: Go unit/contract tests use generated benign fixtures and an ephemeral loopback TLS server, with platform certificate verification tested by rejecting the untrusted test certificate. Python stdlib tests exercise actual route bodies extracted from verified upstream source with analysis mocked; they do NOT import the full application or deserialize model assets. The fork CI also imports the actual FastAPI application in its container with stubbed models, checks server routes and page rendering, and executes Go tests on native Windows, Linux and macOS runners. Database concurrency/retention under load, Windows reparse-point behavior and signed installer packaging remain unverified. The original server's legacy unauthenticated interface is not made production-safe by this extension.


## Explicit, one-candidate content review (phase 3)

Content analysis is disabled by default on both client and server. For a deliberately authorized deployment, add the enrolled native agent ID to the server's SHELLSWEEP_NATIVE_CONTENT_AGENTS JSON array; its existing per-agent authentication token is still required. The operator must first generate and review a complete metadata report and have its exact candidate already acknowledged at the authorized server. Only then, after reviewing the candidate and its potential sensitivity, may they explicitly invoke a separate one-file review command. No remote config or server response can select content. Do not collect credentials, secrets, or unrelated files.

```
shellsweep-agent submit-reviewed -root ABSOLUTE_APPROVED_WEBROOT -report REVIEWED_LOCAL_REPORT.json -path EXACT_RELATIVE_PATH -sha256 EXACT_REVIEWED_SHA256 -server https://AUTHORIZED-SERVER -agent-id native-fixture -computer-name fixture-host -confirm 'https://AUTHORIZED-SERVER|EXACT_RELATIVE_PATH|EXACT_REVIEWED_SHA256'
```

The origin, relative path and SHA-256 must exactly match confirmation and a unique candidate in the local report. The agent checks the file's regular-file status, symbolic link boundaries, original size, modification time, raw hash and UTF-8 decoding. A changed candidate must be rescanned and reviewed. Read and body bounds are 1 MiB and 2 MiB respectively. One explicit HTTPS POST uses the existing results route with a distinct protocol marker, checks the precise acknowledgement, and does not follow redirects, retry, upload a batch, or persist content locally. The server separately checks enrollment, content opt-in, recorded candidate metadata, raw-byte size/hash and strict UTF-8 before invoking the existing model, text heuristics and locally enabled YARA. Analysis results are recorded in the existing findings table with the raw digest, and exact replay is deduplicated by a separate ledger. Pending metadata counts exclude completed content reviews. Automatic AI or VirusTotal calls are not invoked. Any subsequent existing dashboard AI or external-service action remains a separate decision. HTTPS ingress, administrator-owned roots and retention/access controls are still necessary. Content may contain sensitive data; only use when explicitly authorized, and only where the server and its storage are approved for that data.

GET /api/agent_config remains a legacy route; this native client deliberately does not read or act on remote filesystem scope or configuration. The content pathway does not require it. Tests use only synthetic HTML, local TLS and controlled prediction/YARA fixtures; no upstream model or customer content is loaded.


## Preview builds and installation scope

The Native agent CI workflow builds six platform/architecture combinations (Windows, Linux, macOS; AMD64 and ARM64) and packages each unsigned preview binary with a SHA-256 checksum. Download from the matching fork workflow run. Verify the checksum before use and choose an explicit, administrator-approved test root and local policy. No service, scheduled task, automatic updater, driver or privileged installer is created by these preview artifacts. A production install and scheduling design, signed releases and validated bundled-model provenance are separate release gates.

The container smoke workflow builds both Linux architectures with a Python 3.13 hash lock, checks imports and non-root writes, and exercises the application in a network-disabled container using benign fixtures and deterministic stand-ins for the serialized model and vectorizer. This checks application integration, not detection accuracy or model provenance. Existing externally configured AI and VirusTotal actions are not exercised.

The bundled classifier's inert byte metadata identifies scikit-learn 1.3.0; the Python 3.13 runtime lock resolves 1.10.0. Cross-version model persistence is explicitly unsupported by [scikit-learn](https://scikit-learn.org/stable/model_persistence.html). Do not assume model parity or deserialize an unverified bundled pickle. A reviewed training corpus, reproducible model build and validation against representative known-benign and authorized known-malicious samples are release prerequisites. The loopback HTTPS integration test uses a classifier fitted in memory on harmless fixture categories and an inert literal YARA rule, never the production model.

## Optional administrator-hosted, versioned downloads

Standalone Windows EXE is sufficient for this preview. The optional app endpoint only delivers a binary; it never installs, executes, enrolls, schedules, updates or grants access on the receiving host. It is disabled unless all three server settings are configured by the administrator:

- SHELLSWEEP_ARTIFACT_ROOT: canonical absolute directory, outside static files, mounted read-only to the server. The server opens only regular files beneath this directory with descriptor-relative, no-follow operations on supported platforms.
- SHELLSWEEP_ARTIFACT_MANIFEST: immutable version/platform/architecture SHA-256 allowlist, for example {"0.1.0-preview":{"windows-amd64":"<verified 64 lowercase hex SHA-256>"}}. Values must be independently verified checksums from the intended CI or release artifact. Never overwrite a published version; provision a different explicit version for a different build. The manifest is configuration, not generated from requested files.
- SHELLSWEEP_DOWNLOAD_TOKEN: dedicated, high-entropy download-only secret of at least 32 characters, different from agent enrollment credentials. Configure and distribute using the approved secret manager. HTTPS ingress, limited authorized users and request rate limiting are required.

Extract only the matching, independently reviewed CI artifact into the approved directory layout, such as VERSION/windows-amd64/shellsweep-agent.exe. The only supported target combinations are windows, linux and darwin, each with amd64 or arm64. Linux/macOS use shellsweep-agent without an extension. Unconfigured, missing, invalid, symlinked, oversized or checksum-mismatched artifacts are rejected. No arbitrary filenames or external fetches are accepted.

With the dedicated download token already available in your PowerShell environment, a download-only example is:

```powershell
Invoke-WebRequest -Uri 'https://AUTHORIZED-SHELLSWEEP-SERVER/api/agent_download/0.1.0-preview/windows/amd64' -Headers @{Authorization = "Bearer $env:SHELLSWEEP_DOWNLOAD_TOKEN"} -MaximumRedirection 0 -OutFile '.\shellsweep-agent.exe'
```

Use HTTPS with normal certificate validation. Verify the downloaded file before opening or executing it:

```powershell
Get-FileHash -Algorithm SHA256 '.\shellsweep-agent.exe'
Get-AuthenticodeSignature '.\shellsweep-agent.exe'
```

Compare SHA-256 against the independently trusted, reviewed artifact digest; a checksum shown by the same download server is not independent authenticity evidence. Current CI previews are unsigned, so a missing valid Authenticode signature is expected for previews; do not treat this as a production trusted release. No public release or artifact provisioning is performed by enabling the route code alone. Verify the intended platform, release provenance, signature policy, and approved scope before a separately authorized manual test. The app does not provide a remote execution or install command.


## Training a modern server model

The historical training script referenced a Windows-only folder and a separate benign folder not present in this repository. The replacement trainer accepts a locally provisioned, reviewed UTF-8 corpus manifest. It retains the original TF-IDF/logistic-regression model family, fits vocabulary on training data only, rejects duplicate files and family/source group leakage across train/validation sets, reports holdout confusion matrix and per-class precision/recall, and writes new model files into a separate never-overwritten directory with exact version and checksum provenance. Contents are inert text; no execution, network acquisition or automatic deployment occurs.

A manifest is a JSON array with one object per explicitly approved file: `path` (root-relative slash-separated path), `label` (0 benign, 1 independently verified webshell), `split` (train or validation), `group` (family/source grouping assigned before splitting), and `sha256` (actual raw file digest). Keep related variants in the same group and use an independently labeled, representative validation population. Metrics from synthetic fixtures are **not** detection-performance evidence. Do not label arbitrary high-entropy files as malicious.

```
python train_model.py --corpus-root APPROVED_LOCAL_CORPUS --manifest reviewed-manifest.json --output-dir NEW_MODEL_DIRECTORY
```

Use the same locked runtime as the target deployment (ideally the isolated Linux container) and an independently approved corpus. `--fixture-only` marks a toy model that the deployment loader refuses. After reviewing validation quality and artifact provenance, an administrator may mount a candidate directory read-only and configure `SHELLSWEEP_MODEL_DIR` and `SHELLSWEEP_MODEL_MANIFEST_SHA256` to its independently approved manifest digest. The loader verifies exact dependency/Python versions, artifact SHA-256 values, and rejects fixture models before any deserialization. Neither checksums nor this option establish trust in an externally sourced pickle. Verify that the model was generated in your own controlled environment. Legacy model behavior is unchanged when the new directory is not configured; it remains a separate release gate.


### Preparing agent downloads

The native CI packages the six preview binaries into a single `verified-agent-download-bundle` artifact. The bundle includes the immutable commit-qualified version directory and a `manifest.json` matching the server's required platform/hash catalog. Extract it into an administrator-controlled read-only directory and configure the download route using that directory, its independently reviewed manifest JSON, a dedicated token and TLS-protected ingress. The PowerShell command above is a download-only example; substitute the exact version listed in the verified bundle. No public release, background execution or installer is created by CI.
