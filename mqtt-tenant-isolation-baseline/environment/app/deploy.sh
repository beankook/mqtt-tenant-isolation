#!/bin/bash
# Entry point: regenerate auth/ACL, then (re)start the broker. Persisted state in /app/state is kept.
set -e
pkill mosquitto 2>/dev/null || true
sleep 1
python3 /app/gen_acl.py
mosquitto -d -c /app/mosquitto.conf
for i in $(seq 1 20); do
  (echo > /dev/tcp/127.0.0.1/1883) 2>/dev/null && exit 0
  sleep 0.5
done
echo "broker did not start" >&2; exit 1
