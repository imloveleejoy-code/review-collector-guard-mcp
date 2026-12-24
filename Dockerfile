# review-collector-guard-mcp — minimal container for $0 free-tier hosting (Render Free 512 MB).
#
# Pure Python 3.12 standard library — no pip packages, no paid APIs, no LLM, no network calls.
# The official python:3.12-slim image ships tzdata, which the IANA timezone lookup (zoneinfo) uses.
#
# Build context is this directory (projects/review-collector-mcp):
#   cd projects/review-collector-mcp
#   docker build -t review-collector-guard-mcp .
#
# Run locally:
#   docker run --rm -p 8080:8080 review-collector-guard-mcp
#
# Run with the free-quota envelope:
#   docker run --rm -p 8080:8080 \
#     -e FREE_CALLS_PER_DAY=3 -e RATE_LIMIT_ENABLED=true -e RATE_LIMIT_MAX_CALLS=60 \
#     review-collector-guard-mcp
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    FREE_CALLS_PER_DAY=3 \
    RATE_LIMIT_ENABLED=true \
    RATE_LIMIT_MAX_CALLS=60 \
    RATE_LIMIT_WINDOW_SECONDS=60

WORKDIR /app

# No third-party dependencies (kept for convention; the file has comments only).
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY engine.py /app/engine.py
COPY tools.py /app/tools.py
COPY server.py /app/server.py
COPY data/ /app/data/

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 appuser \
 && chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request,sys; p=os.environ.get('PORT','8080'); sys.exit(0 if urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3).status == 200 else 1)"

CMD ["python", "server.py"]
