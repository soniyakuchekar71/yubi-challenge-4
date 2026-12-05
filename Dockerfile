FROM python:3.12.8-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY tests ./tests
# Default: run the end-to-end audit on sample data (about 10s).
CMD ["python", "-m", "voiceaudit", "run", "--calls", "20000", "--out", "out"]
