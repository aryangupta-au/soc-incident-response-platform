FROM python:3.12-slim

WORKDIR /app
COPY soc_ir ./soc_ir
COPY config.example.json ./config.example.json

# Run as a non-root user; the database lives on a writable volume.
RUN useradd --create-home soc && mkdir -p /data && chown soc:soc /data
USER soc

ENV SOC_IR_DB=/data/soc_ir.db SOC_IR_HOST=0.0.0.0 SOC_IR_PORT=8765
EXPOSE 8765
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=4)"

CMD ["python", "-m", "soc_ir", "serve"]
