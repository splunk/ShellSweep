# Build-only compatibility bridge for the exact checked-in original model.
# The legacy scikit-learn runtime never enters the server image.
FROM python:3.11-slim AS legacy-model-export
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
WORKDIR /legacy
COPY migration/legacy-requirements.lock.txt /legacy/requirements.lock.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /legacy/requirements.lock.txt
COPY models/model.pkl models/vectorizer.pkl /legacy/
COPY migration/export_legacy.py /export.py
RUN mkdir /export && chown 65534:65534 /export
USER 65534:65534
# Hash-check before deserialization; no network, credentials or input files besides the committed model.
RUN --network=none python /export.py > /export/legacy.json

# Build-only Astro stage: the pinned multi-platform Node image never enters runtime.
FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS astro-ui-build
ENV ASTRO_TELEMETRY_DISABLED=1
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/astro.config.mjs ui/verify.mjs ui/prepare-templates.mjs ./
COPY templates /templates
COPY ui/src ./src
RUN --network=none npm run build && npm run verify

FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
RUN groupadd --system app \
    && useradd --system --gid app --home-dir /app app \
    && chown app:app /app

COPY requirements.lock.txt ./
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock.txt
COPY --chown=app:app . .
COPY --from=astro-ui-build --chown=app:app /ui/dist /app/ui/dist
COPY --from=astro-ui-build --chown=app:app /ui/server-templates /app/ui/server-templates
COPY --from=legacy-model-export --chown=app:app /export/legacy.json /tmp/legacy.json
USER app
# Preserve the original vocabulary, IDF and learned weights, but write artifacts in the
# current runtime format. Build fails unless known benign fixture predictions match.
RUN --network=none python migration/reconstruct_release.py /tmp/legacy.json /app/models \
    && rm /tmp/legacy.json
EXPOSE 8080
CMD ["python", "run.py"]
