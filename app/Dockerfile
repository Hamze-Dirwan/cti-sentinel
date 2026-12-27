FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && \
    apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-ara tesseract-ocr-rus tesseract-ocr-fas && \
    rm -rf /var/lib/apt/lists/*
RUN adduser --disabled-password --gecos "" ctiuser
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /data /tmp/quarantine && chown -R ctiuser:ctiuser /app /data /tmp/quarantine
USER ctiuser
CMD ["python", "-u", "main.py"]