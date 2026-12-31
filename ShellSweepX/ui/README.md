# Astro console preview

The ShellSweepX Astro console covers the overview, Analysis, Agents, and Settings. The existing FastAPI routes, Jinja forms and action scripts are preserved inside Astro-generated shared workspace layouts. There are no new record or credential APIs. It has no Node runtime or CDN dependencies; the same FastAPI process serves the built static assets at `/ui/`.

From the repository root:

```sh
npm ci --prefix ShellSweepX/ui
npm run build --prefix ShellSweepX/ui
npm run verify --prefix ShellSweepX/ui
cd ShellSweepX
# Use your existing Python environment and approved model artifacts:
python -m uvicorn run:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080/ui/. Without built assets, the existing dashboard at `/` is unchanged. The Docker build includes the console automatically: `docker build -t shellsweepx:local ShellSweepX`. A digest-pinned Node build stage installs the locked dependencies, builds and verifies Astro, then copies the generated public distribution and private server-only Jinja templates into the existing Python server image. The build stages templates outside the public static directory; incomplete builds fall back to the original templates. Host-generated distributions and node_modules are ignored. No Node runtime is added to the server image. Do not expose the existing server outside a trusted, access-controlled environment; the Astro preview does not add authentication or change the server's security boundary.

The console reads the same aggregate counts displayed by the classic dashboard via `/ui/summary` (no raw contents, keys, file paths or new sensitive data), plus existing chart, recent-detection, and agent APIs. Metadata candidates are explicitly not analyzed and are excluded from detection rates. Recent detections and agent activity are locally filterable, using text-only DOM rendering. Any upload, raw content review, settings or AI triage remains in the existing explicitly selected server workflow within the Astro layouts. Nothing is automatically submitted or sent to external services.

The test fixture is synthetic and the model is stubbed. It is not a detector accuracy evaluation.

```sh
cd ShellSweepX
python -m unittest -v test_astro_ui
```
