FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLCONFIGDIR=/tmp/matplotlib \
    INTELAGG_DATA=/data

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . \
    && useradd --system --no-create-home --uid 10001 intelagg \
    && install -d -o intelagg /data

# No root, a read-only root filesystem works (the feeds and the database live in /data), and the service has to
# listen on all interfaces inside a container. The default command serves the API and updates the feeds hourly.
USER intelagg
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"]
ENTRYPOINT ["intelagg"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--update-every", "3600"]
