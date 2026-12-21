FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gifsicle && rm -rf /var/lib/apt/lists/*
WORKDIR /guard
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY guard.py wallet.py advisory.py ./
USER 65534:65534
CMD ["uvicorn","guard:app","--host","0.0.0.0","--port","8700","--no-access-log","--limit-concurrency","6"]
