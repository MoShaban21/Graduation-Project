#!/bin/bash
echo "Starting Hybrid IDS..."
cd "$(dirname "$0")"
./ids-env/bin/python3 -m core.ids_runner
