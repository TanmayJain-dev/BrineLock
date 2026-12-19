FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY . /app

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /bin/sh brinelock \
    && chown -R brinelock:brinelock /app

USER brinelock

ENV PORT=8000
ENV HOST=0.0.0.0

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get("PORT", "8000")}/v1/health', timeout=3)" || exit 1

CMD ["sh", "-c", "uvicorn brinelock.web.app:create_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
