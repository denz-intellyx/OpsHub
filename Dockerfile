FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 10001 --no-create-home opshub \
 && mkdir /data && chown opshub /data
COPY opshub opshub
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    OPSHUB_CONFIG=/config/config.toml OPSHUB_GOOGLE_KEY=/config/google-key.json OPSHUB_DB=/data/opshub.db
USER opshub
HEALTHCHECK --interval=5m --timeout=10s --start-period=3h CMD test "$(cat /data/heartbeat)" -gt "$(date +%s)"
ENTRYPOINT ["python", "-m", "opshub"]
CMD ["run"]
