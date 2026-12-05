FROM pentest-core:latest

USER root
RUN pip install --no-cache-dir pytest==8.3.4 httpx==0.28.1
USER 1000:1000

ENV PYTHONPATH=/app
WORKDIR /tests
CMD ["pytest", "-v", "--tb=short"]
