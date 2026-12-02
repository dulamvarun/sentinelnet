#!/bin/bash
set -euo pipefail

echo "[attacker] Lab attacker container ready. Target VICTIM_IP=${VICTIM_IP:-172.28.0.20}"
exec sleep infinity
