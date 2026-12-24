# EviForge with ExifTool, which knows more picture formats. The usual image goes without it, because every parser is one more way in.
# docker build -f docker/api.Dockerfile -t eviforge . && docker build -f docker/tools.Dockerfile -t ghcr.io/xxxxxxxxxx8/eviforge:1 .
ARG EVIFORGE=eviforge
FROM ${EVIFORGE}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl && rm -rf /var/lib/apt/lists/*
USER 10001:10001
