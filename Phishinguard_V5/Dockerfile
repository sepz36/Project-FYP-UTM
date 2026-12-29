# PhishinGuard v2 - imej production (non-root)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FLASK_ENV=production

WORKDIR /app

# tzdata: zon masa Asia/Kuala_Lumpur; ca-certificates: HTTPS ke Supabase/Resend/laman yang diimbas
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip install -r requirements.txt

COPY . .

RUN useradd --create-home appuser && \
    chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

# 1. Cipta/semak skema DB + admin awal (idempotent)  2. Jalankan Gunicorn
CMD ["sh", "-c", "python -c 'import database as db; db.create_db(); db.bootstrap_admin()' && exec gunicorn app:app --worker-class gthread --workers ${WEB_CONCURRENCY:-2} --threads ${WEB_THREADS:-4} --timeout 90 --bind 0.0.0.0:${PORT:-8080} --access-logfile - --error-logfile -"]
