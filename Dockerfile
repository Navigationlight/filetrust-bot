FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

# libmagic потрібна для визначення реального типу файлу за вмістом
RUN apt-get update \
    && apt-get install -y --no-install-recommends libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Бот працює під звичайним користувачем без прав адміністратора
RUN useradd --system --uid 10001 --home-dir /app app \
    && mkdir /data && chown app /data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY scripts ./scripts

USER app
CMD ["python", "-m", "filetrust"]
