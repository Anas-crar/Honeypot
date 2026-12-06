FROM python:3.13-alpine

WORKDIR /app
COPY service/requirements.txt /app/service/requirements.txt
RUN pip install --no-cache-dir -r /app/service/requirements.txt && \
    adduser -D -u 1000 cam

COPY device.yaml /app/device.yaml
COPY service/ /app/service/
COPY web/ /app/web/

RUN mkdir -p /var/log/trapsig && chown -R cam:cam /app /var/log/trapsig

USER cam
EXPOSE 80/tcp 554/tcp
CMD ["python3", "/app/service/app.py"]
