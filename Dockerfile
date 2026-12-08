FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV NETMON_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "run.py", "--host", "0.0.0.0", "--port", "8080"]
