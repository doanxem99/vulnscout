FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VULNSCOUT_DB=/app/data/vulnscout.db

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 10001 vulnscout \
    && mkdir -p /app/data \
    && chown -R vulnscout:vulnscout /app
USER vulnscout

EXPOSE 8000

CMD ["vulnscout", "serve", "--host", "0.0.0.0", "--port", "8000"]
