# Application image: FastAPI backend + Streamlit dashboard + the four scanners.
#   docker compose up --build
FROM python:3.12-slim AS base

ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.76.2
ARG SEMGREP_VERSION=1.179.0
ARG CHECKOV_VERSION=3.4.14
ARG TARGETARCH=amd64

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PIP_EXTRA_INDEX_URL=https://download.pytorch.org/whl/cpu \
    HF_HOME=/opt/hf-cache

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates git graphviz \
 && rm -rf /var/lib/apt/lists/*

# Scanner binaries, verified against the checksums published with each release.
RUN set -eux; \
    case "$TARGETARCH" in amd64) GL=x64; TV=64bit ;; arm64) GL=arm64; TV=ARM64 ;; *) exit 1 ;; esac; \
    cd /tmp; \
    curl -sSfLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL}.tar.gz"; \
    curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o gl.sha; \
    grep " gitleaks_${GITLEAKS_VERSION}_linux_${GL}.tar.gz\$" gl.sha | sha256sum -c -; \
    tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_${GL}.tar.gz" -C /usr/local/bin gitleaks; \
    curl -sSfLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TV}.tar.gz"; \
    curl -sSfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" -o tv.sha; \
    grep " trivy_${TRIVY_VERSION}_Linux-${TV}.tar.gz\$" tv.sha | sha256sum -c -; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${TV}.tar.gz" -C /usr/local/bin trivy; \
    rm -f /tmp/*.tar.gz /tmp/*.sha

# Semgrep and Checkov each in their own virtualenv (their pins conflict with FastAPI's).
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install "semgrep==${SEMGREP_VERSION}" \
 && python -m venv /opt/checkov && /opt/checkov/bin/pip install "checkov==${CHECKOV_VERSION}" \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
 && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
# Bake the embedding model into the image so the container works offline.
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')" \
 && chmod -R a+rX /opt/hf-cache

COPY . .
RUN useradd --system --uid 10001 --create-home app && chown -R app /app
USER app

EXPOSE 8000 8501
HEALTHCHECK --interval=30s --timeout=5s --retries=5 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)" || exit 1
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
