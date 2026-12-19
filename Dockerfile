FROM python:3.11-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml requirements.txt README.md /build/
COPY brinelock /build/brinelock
COPY brinelock_bench /build/brinelock_bench

RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.11-slim AS runtime

WORKDIR /app

COPY --from=builder /install /usr/local
COPY --chown=root:root pyproject.toml README.md /app/
COPY --chown=root:root brinelock /app/brinelock
COPY --chown=root:root brinelock_bench /app/brinelock_bench

RUN useradd --create-home --shell /bin/sh --uid 10001 brinelock \
    && chmod -R a-w /app

USER brinelock

ENV PORT=8000
ENV HOST=0.0.0.0
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/v1/health', timeout=3)"]

CMD ["sh", "-c", "exec uvicorn brinelock.web.app:create_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
