FROM golang:1.25-bookworm AS golang
FROM node:22-bookworm
COPY --from=golang /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:/opt/semgrep/bin:${PATH}" SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv && rm -rf /var/lib/apt/lists/* && \
    python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.164.0 && \
    npm install --global @tar_9897/certus-ai@2.2.5
USER node
ENV HOME=/tmp/home GOTOOLCHAIN=local CERTUS_DASHBOARD_SYNC=false
WORKDIR /repo
ENTRYPOINT ["sh","-ec","mkdir -p /tmp/home; git config --global --add safe.directory /repo; certus scan . --no-clone --output /tmp/report.json >/tmp/log 2>&1; cat /tmp/report.json"]
