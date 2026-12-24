# The worker is the usual image with another command. docker-compose.prod.yml does the same in one line and does not need this file.
ARG EVIFORGE=eviforge
FROM ${EVIFORGE}
HEALTHCHECK NONE
CMD ["python", "-m", "eviforge.worker"]
