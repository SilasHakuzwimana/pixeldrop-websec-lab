FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Flag path used inside the container (matches the brief).
ENV FLAG_PATH=/data/secret.flag
RUN mkdir -p /data /app/static/uploads /app/data/uploads

EXPOSE 5001 5002
CMD ["python", "vulnerable_upload.py"]
