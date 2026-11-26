# netsentinel - offline analysis + dashboard image.
# Live capture inside a container needs host networking and raw-socket capability:
#   docker run --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN netsentinel live --iface eth0
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[live]"

COPY rules ./rules
COPY tests/data/sample.pcap ./tests/data/sample.pcap

# Drop root for everything except live capture (which is granted capabilities explicitly).
RUN useradd --create-home --uid 10001 sentinel && mkdir -p /app/models && chown sentinel /app/models
USER sentinel

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

ENTRYPOINT ["netsentinel"]
# Binding to 0.0.0.0 inside the container: set NETSENTINEL_INGEST_TOKEN when exposing the port.
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
