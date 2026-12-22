#!/bin/bash
# Double-click this file to start the Barangay Profiling Python version.
# It sets itself up the first time, then opens the system in your browser.
# Leave this Terminal window open while you use the system. Close it, or press
# Control-C, to stop the server.

cd "$(dirname "$0")" || exit 1

echo "Barangay Profiling - Python version"
echo "Folder: $(pwd)"
echo

PY=""
if [ -x .venv/bin/python ]; then
    PY=".venv/bin/python"
else
    echo "First run - setting up..."
    if python3 -m venv .venv 2>/dev/null && [ -x .venv/bin/python ]; then
        PY=".venv/bin/python"
        .venv/bin/python -m pip install --quiet --upgrade pip
        .venv/bin/pip install --quiet -r requirements.txt || {
            echo "Could not install Flask. Are you online?"; read -r -p "Press Return to close."; exit 1; }
    else
        # No venv available on this Mac - fall back to a per-user install.
        echo "Using a per-user install instead of a virtual environment."
        python3 -m pip install --quiet --user -r requirements.txt || {
            echo "Could not install Flask. Are you online?"; read -r -p "Press Return to close."; exit 1; }
        PY="python3"
    fi
fi

if [ ! -f brgy.db ]; then
    echo "Creating the sample database..."
    $PY seed.py && $PY seed_users.py
fi

echo
echo "Starting the server on http://127.0.0.1:5055"
echo "Sign in as:  admin / admin123   secretary / secretary123   resident / resident123"
echo
echo "Keep this window open. Press Control-C here to stop."
echo

$PY app.py &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT INT TERM
sleep 3
open "http://127.0.0.1:5055"
wait $SERVER
