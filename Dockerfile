FROM python:3.13.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/app/data/threat_log.db \
    FLASK_DEBUG=false

WORKDIR /app

RUN groupadd --system analyzer \
    && useradd --system --gid analyzer --home-dir /app analyzer

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY knowledge ./knowledge
COPY data/sample_auth.log ./data/sample_auth.log

RUN mkdir -p /app/data \
    && chown -R analyzer:analyzer /app

USER analyzer

EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=2)"

CMD ["gunicorn", "--chdir", "src", "--bind", "0.0.0.0:5000", "--worker-class", "gthread", "--workers", "1", "--threads", "4", "--timeout", "60", "--graceful-timeout", "30", "--access-logfile", "-", "--error-logfile", "-", "--worker-tmp-dir", "/dev/shm", "api:create_app()"]
