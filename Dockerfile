# Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Copy code and any requirements file
COPY . .

# Install deps if requirements.txt exists (silent if none)
RUN pip install --no-cache-dir -r requirements.txt || true


# Use ENTRYPOINT so passed args are forwarded to the script
ENTRYPOINT ["python", "scanner_upgraded.py"]

# Default CMD (can be overridden)
CMD ["127.0.0.1", "--mode", "tcp", "--mode-presets", "quick"]
