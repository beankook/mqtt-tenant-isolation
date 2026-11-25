#!/bin/bash
# Verifier entry (shared mode). Runs every world; reward 1 only if ALL tests pass.
mkdir -p /logs/verifier
if pytest /tests/test_isolation.py -rA --junitxml=/logs/verifier/junit.xml; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
pkill mosquitto 2>/dev/null || true
