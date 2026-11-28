# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

WORKDIR /app

# Dependencies first: this layer is cached until requirements.txt changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Run as an unprivileged user.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin gateway
COPY --chown=gateway:gateway app ./app
COPY --chown=gateway:gateway scripts ./scripts
RUN chown gateway:gateway /app
USER gateway

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT','8000'), timeout=3)" || exit 1

# The entrypoint creates/verifies the schema ONCE before any worker starts (two workers creating
# tables concurrently on first boot can collide), then execs the command. In `sh -c '...' --`,
# the `--` becomes $0 and the CMD (or compose `command:`) becomes "$@".
ENTRYPOINT ["sh", "-c", "python -m scripts.init_db && exec \"$@\"", "--"]

# Render and Railway inject PORT; WEB_CONCURRENCY sets the worker count (uvicorn reads it).
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]