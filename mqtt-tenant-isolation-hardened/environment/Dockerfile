# Pin versions in docs/env.md after resolving them (apt and pip). Network at build time only.
FROM ubuntu@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      mosquitto=2.0.18-1build3 mosquitto-clients=2.0.18-1build3 python3 python3-pip python3-yaml procps jq \
    && rm -rf /var/lib/apt/lists/*
RUN pip3 install --break-system-packages --no-cache-dir paho-mqtt==2.1.0 pytest==8.4.1
WORKDIR /app
COPY app/ /app/
RUN chmod +x /app/deploy.sh /app/legacy/seed_state.py && mkdir -p /app/build /app/state && chmod 755 /app/build && chmod 777 /app/state \
    && python3 /app/legacy/seed_state.py
