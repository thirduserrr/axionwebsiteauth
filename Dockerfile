FROM python:3.11-slim
WORKDIR /app
COPY axion_auth_server.py /app/axion_auth_server.py
COPY status_monitor.py /app/status_monitor.py
COPY dashboard /app/dashboard
ENV PYTHONUNBUFFERED=1
# Hosting platforms inject PORT.
CMD ["sh", "-c", "python axion_auth_server.py --host 0.0.0.0 --port ${PORT:-8787}"]
