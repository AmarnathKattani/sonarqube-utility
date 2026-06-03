FROM python:3.12-slim AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends libxml2-dev libxslt1-dev gcc && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends libxml2 libxslt1.1 curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r appuser && useradd -r -g appuser -d /app appuser

COPY --from=builder /install /usr/local

WORKDIR /app
COPY sonar_validator.py index.html rules.json ./
RUN mkdir -p /app/data /tmp && chown -R appuser:appuser /app /tmp

USER appuser

ENV PORT=8080
ENV READINESS_CHECK_PATH=/health
ENV AWS_LWA_READINESS_CHECK_PATH=/health
ENV AWS_LWA_PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:${PORT}/health || exit 1

CMD ["python", "sonar_validator.py"]
