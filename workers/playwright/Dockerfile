FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN pip install --no-cache-dir playwright==1.49.1 && \
    playwright install --with-deps chromium && \
    chmod -R a+rX /ms-playwright

RUN groupadd -g 1000 pentest && \
    useradd -u 1000 -g pentest -m -s /bin/bash pentest

WORKDIR /worker
COPY capture.py /worker/capture.py
USER 1000:1000

ENTRYPOINT ["python", "/worker/capture.py"]
