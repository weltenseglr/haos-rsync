FROM ghcr.io/home-assistant/base-python:3.14-alpine3.24

RUN apk add --no-cache rsync openssh-client-default

COPY app /app/app
COPY static /app/static
COPY root /
WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN chmod a+x /run.sh

LABEL io.hass.type="app" io.hass.arch="aarch64|amd64"

CMD ["/run.sh"]

