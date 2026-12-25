# One image for the server, the worker and the command line.
FROM python:3.13-slim AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src src
RUN python -m venv /opt/eviforge && /opt/eviforge/bin/pip install --no-cache-dir --disable-pip-version-check ".[postgres]"

FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/xxxxxxxxxx8/EviForGe" \
      org.opencontainers.image.description="A forensics workspace that stays on your own machine"
RUN useradd --uid 10001 --home-dir /data --no-create-home --shell /usr/sbin/nologin eviforge \
 && install -d -o eviforge -g eviforge -m 700 /data /data/tmp
COPY --from=build /opt/eviforge /opt/eviforge
# Uploads pass through the temporary folder, and disk images are too big for the memory behind /tmp.
ENV PATH=/opt/eviforge/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/data/tmp \
    EVIFORGE_DATA_DIR=/data \
    EVIFORGE_BIND_HOST=0.0.0.0
USER 10001:10001
WORKDIR /data
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s CMD ["python", "-c", "import os, urllib.request as web; web.urlopen('http://127.0.0.1:' + (os.getenv('EVIFORGE_BIND_PORT') or '8000') + '/api/health', timeout=4)"]
CMD ["eviforge", "api"]
