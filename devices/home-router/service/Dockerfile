FROM python:3.13-slim

WORKDIR /app
COPY service/requirements.txt /app/service/requirements.txt
RUN pip install --no-cache-dir -r /app/service/requirements.txt && \
    useradd -m -u 1000 routeruser

COPY _shared/ /app/_shared/
COPY device.yaml /app/device.yaml
COPY service/ /app/service/
COPY web/ /app/web/

RUN mkdir -p /var/log/trapsig && chown -R 1000:1000 /app /var/log/trapsig

USER 1000:1000
EXPOSE 80/tcp 53/tcp 53/udp 1900/udp 49152/tcp
CMD ["python3", "/app/service/app.py"]
