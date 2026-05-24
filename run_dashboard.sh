#!/bin/bash
echo "Starting IDS Dashboard → http://localhost:5000"
cd "$(dirname "$0")"
./ids-env/bin/python3 dashboard/app.py
