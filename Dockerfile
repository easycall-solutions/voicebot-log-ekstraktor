FROM python:3.13-slim
WORKDIR /app
# Skrypt nie jest kopiowany: compose.yml montuje katalog projektu w /app.
ENTRYPOINT ["python", "/app/logi.py"]
