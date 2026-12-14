#!/usr/bin/env bash
# Aegis launcher for macOS and Linux.
#   bash run.sh            set up (first time only) and open the dashboard
#   bash run.sh demo       any other words are passed to aegis, e.g. "bash run.sh demo --all"
set -e
cd "$(dirname "$0")"

# ---- find Python 3.10 or newer
PY=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 &&
     "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PY="$candidate"
    break
  fi
done
if [ -z "$PY" ]; then
  echo
  echo "  Python 3.10 or newer was not found."
  echo "  macOS:  install it from https://www.python.org/downloads/ (or: brew install python)"
  echo "  Ubuntu: sudo apt install python3 python3-venv"
  echo
  exit 1
fi

# ---- first run: create a private environment and install Aegis into it
if [ ! -f .venv/.aegis-installed ]; then
  echo "Setting up Aegis for the first time. This takes about a minute..."
  if [ ! -x .venv/bin/python ]; then
    if ! "$PY" -m venv .venv; then
      echo
      echo "  Could not create a virtual environment."
      echo "  On Ubuntu/Debian run: sudo apt install python3-venv   then try again."
      rm -rf .venv
      exit 1
    fi
  fi
  .venv/bin/python -m pip install --quiet --disable-pip-version-check -e .
  touch .venv/.aegis-installed
  echo "Setup finished."
fi

if [ $# -gt 0 ]; then
  exec .venv/bin/python -m aegis "$@"
fi

echo
echo "  Aegis is starting at http://127.0.0.1:8000"
echo "  Keep this window open while you use it. Press Ctrl+C to stop."
echo
(
  sleep 3
  if command -v open >/dev/null 2>&1; then open http://127.0.0.1:8000
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open http://127.0.0.1:8000
  fi
) >/dev/null 2>&1 &
exec .venv/bin/python -m aegis serve
