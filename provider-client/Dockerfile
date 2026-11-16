FROM python:3.12-slim
WORKDIR /srv
RUN pip install --no-cache-dir "httpx>=0.27" "PyJWT>=2.8" "cryptography>=42"
COPY client.py .
ENTRYPOINT ["python", "client.py"]
