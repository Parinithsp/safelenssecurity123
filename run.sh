#!/usr/bin/env bash
# Mac / Linux: creates a virtual environment, installs packages, starts SafeLens
cd "$(dirname "$0")"
python3 -m venv venv && source venv/bin/activate
pip install -q -r requirements.txt
echo "Open http://127.0.0.1:5000"
python app.py
