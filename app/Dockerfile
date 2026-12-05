FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    XDG_CACHE_HOME=/tmp

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl xz-utils ca-certificates libjpeg62-turbo zlib1g fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Instala o binário oficial do Typst (Linux x86_64)
ARG TYPST_VER="v0.13.1"
RUN HOST="github.com" && \
    REPO="typst/typst/releases/download" && \
    FILE="typst-x86_64-unknown-linux-musl.tar.xz" && \
    curl -fsSL "https://${HOST}/${REPO}/${TYPST_VER}/${FILE}" -o /tmp/typst.tar.xz && \
    tar -xJf /tmp/typst.tar.xz -C /tmp && \
    mv /tmp/typst-x86_64-unknown-linux-musl/typst /usr/local/bin/typst && \
    chmod +x /usr/local/bin/typst && \
    rm -rf /tmp/typst*

RUN groupadd -g 1000 pentest && \
    useradd -u 1000 -g pentest -m -s /bin/bash pentest

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
USER 1000:1000

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
