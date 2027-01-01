# Chromium and its system libraries come with the official Playwright image.
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && xvenom setup --no-check

# Jobs, evidence and settings live here: mount a volume to keep them.
ENV XVENOM_HOME=/data
VOLUME ["/data"]
RUN useradd --create-home xv && mkdir -p /data && chown xv /data
USER xv

# Containers have no terminal to come back to: run scans in the foreground.
ENTRYPOINT ["xvenom"]
CMD ["--help"]
