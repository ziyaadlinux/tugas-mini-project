FROM python:3.11-slim

WORKDIR /app

# Membuat non-root user demi keamanan (Least Privilege / Container Security)
RUN adduser --disabled-password --gecos "" appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Buat folder database & berikan izin hanya ke appuser
RUN mkdir -p /app/data/uploads && chown -R appuser:appuser /app

USER appuser

EXPOSE 5000

CMD ["python", "app.py"]
