FROM python:3.11-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 libgl1 libglib2.0-0 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt
COPY *.py ./
COPY static/ ./static/
COPY scripts/ ./scripts/
COPY legal_data/ ./legal_data/
RUN useradd -u 10001 -m -s /usr/sbin/nologin appuser && mkdir -p /var/lib/pii-work/tmp /models/ner_int8 \
 && chown -R appuser:appuser /var/lib/pii-work /models /app
USER appuser
EXPOSE 8000
CMD ["uvicorn", "api_server:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--no-access-log", "--proxy-headers", "--forwarded-allow-ips", "*"]
