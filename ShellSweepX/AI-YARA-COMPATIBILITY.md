# AI triage and YARA compatibility

AI triage is explicitly invoked from the existing analysis interface. Normal native metadata scans and reviewed content analysis do not call external AI services. Only enable provider keys on a trusted, access-controlled deployment. An explicit triage request sends the selected stored content to the configured provider, subject to its terms/retention and your organization's policy. No production credentials are used in CI.

The existing Claude 3.5 Sonnet model was retired October 28, 2025; GPT-4o is scheduled to shut down January 14, 2027. Defaults now use the documented replacements. Override them with environment variables:

- `SHELLSWEEP_OPENAI_MODEL` (default `gpt-6-luna`, Chat Completions)
- `SHELLSWEEP_CLAUDE_MODEL` (default `claude-sonnet-5-5`, Messages)

Both paths retain the existing settings keys and provider selection (OpenAI first when both are configured). Input is bounded to 32 chunks of up to 4,000 characters. Requests have a timeout and bounded retries, a bounded output budget, and non-text/partial/error responses aren't written to the analysis record. OpenAI requests set store=false; that is not a claim of zero data retention. Claude system instructions are sent through the top-level system parameter, and only text response blocks are displayed. No tools or automatic provider fallback. Provider entitlements and live network/API credentials are deployment-specific; tests use the current SDKs over an offline mock transport, not production keys.

YARA rule CRUD accepts local filenames only. Saving settings no longer attempts to rewrite already-loaded rule metadata as source. Re-scanning explicitly re-evaluates stored findings using current rules and clears stale hits; scan errors aren't recorded as matches. The legacy admin/analysis routes still require externally enforced access control.

Official lifecycle references: https://platform.claude.com/docs/en/about-claude/model-deprecations ; https://developers.openai.com/api/docs/deprecations .
