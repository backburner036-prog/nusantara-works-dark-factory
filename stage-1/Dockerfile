FROM python:3.12-slim

WORKDIR /app

# Install runtime dependencies
RUN pip install --no-cache-dir fastapi uvicorn python-multipart

# Copy app source
COPY app /app/app

# Ensure data directory exists and is writable by the container user
RUN mkdir -p /data && chmod 0777 /data

# Healthcheck
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD python3 -c "import os,urllib.request,sys; p=os.environ.get('PORT','8080'); sys.exit(0 if urllib.request.urlopen('http://localhost:'+p+'/health').status==200 else 1)" || exit 1

EXPOSE 8080

COPY app/start.sh /app/start.sh
RUN chmod +x /app/start.sh

CMD ["/app/start.sh"]