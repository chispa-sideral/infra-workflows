# Build context is this directory: docker build components/broker
FROM ghcr.io/astral-sh/uv:0.12.5@sha256:e85be844203885286c60ffad8a858d48afb6c5a5c237ca0e67f12e74b8f174b1 AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
WORKDIR /app

# uv only builds the environment; the runtime image does not carry it.
FROM base AS dependencies
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
# Exactly the locked, hash-checked dependencies; the lock is never updated during a build.
RUN uv sync --frozen --no-dev --no-cache --compile-bytecode

FROM base
# `ssh-keygen -Y verify` checks the signature of a target repository's scope, as the workflow does.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=dependencies /app/.venv .venv
# .dockerignore admits only the service modules; the unprivileged user needs to read and enter them.
COPY infra_broker/ infra_broker/
RUN chmod -R a+rX /app/infra_broker
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
CMD ["python", "-m", "infra_broker"]
