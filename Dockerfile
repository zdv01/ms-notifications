FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EMAIL_SERVICE_HOST=0.0.0.0 \
    EMAIL_SERVICE_PORT=5000

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py config.py mailer.py ratelimit.py ./
COPY templates/ ./templates/

EXPOSE 5000

CMD ["python", "app.py"]
