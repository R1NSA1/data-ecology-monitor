#!/bin/zsh
set -eu
cd "$(dirname "$0")"
if [[ -x .venv/bin/python ]]; then
  runtime=.venv/bin/python
elif [[ -x /opt/anaconda3/bin/python ]]; then
  runtime=/opt/anaconda3/bin/python
else
  runtime=python3
fi
"$runtime" -B -m uvicorn app:app --host 127.0.0.1 --port 8732
