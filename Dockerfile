# =============================================================================
# APIShield Gateway — Backend WAF & Reverse Proxy Container
# =============================================================================
FROM python:3.12-slim

# Prevent Python from writing .pyc files and enable unbuffered stdout/stderr logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install Python dependencies first to leverage Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend source code and test suite
COPY apishield ./apishield
COPY tests ./tests

# Run unit & integration tests during image build to fail fast on regressions
RUN python3 -m unittest discover -v -s tests -t .

# Persist SQLite telemetry inside a dedicated volume mount directory
RUN mkdir -p /data
ENV APISHIELD_DB_PATH=/data/apishield.db

EXPOSE 8000

CMD ["uvicorn", "apishield.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
