"""
SecureForge Example — Python Flask Application
A minimal Flask API demonstrating distroless container best practices.
"""

import logging
import os
import signal
import sys
import time
from datetime import datetime

from flask import Flask, jsonify, request

# Structured logging (JSON format for container environments)
logging.basicConfig(
    level=logging.INFO,
    format='{"time": "%(asctime)s", "level": "%(levelname)s", "message": "%(message)s"}',
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger(__name__)

app = Flask(__name__)
START_TIME = time.time()


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/healthz", methods=["GET"])
def healthz():
    """Kubernetes liveness probe endpoint."""
    return jsonify({"status": "ok", "uptime_seconds": round(time.time() - START_TIME)}), 200


@app.route("/readyz", methods=["GET"])
def readyz():
    """Kubernetes readiness probe endpoint."""
    return jsonify({"status": "ready"}), 200


@app.route("/", methods=["GET"])
def index():
    """Root endpoint."""
    return jsonify({
        "service": "secureforge-python-example",
        "version": "1.0.0",
        "runtime": sys.version.split()[0],
        "environment": os.environ.get("FLASK_ENV", "unknown"),
    })


@app.route("/api/v1/items", methods=["GET"])
def list_items():
    """Example list endpoint."""
    items = [
        {"id": 1, "name": "Alpha", "created_at": datetime.utcnow().isoformat() + "Z"},
        {"id": 2, "name": "Beta",  "created_at": datetime.utcnow().isoformat() + "Z"},
    ]
    return jsonify({"items": items, "total": len(items)})


@app.route("/api/v1/items/<int:item_id>", methods=["GET"])
def get_item(item_id: int):
    """Example get-by-ID endpoint."""
    if item_id not in (1, 2):
        return jsonify({"error": "Item not found"}), 404
    return jsonify({"id": item_id, "name": "Example", "status": "active"})


@app.route("/api/v1/echo", methods=["POST"])
def echo():
    """Echo POST body back — for testing."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON body"}), 400
    return jsonify({"echo": data, "timestamp": datetime.utcnow().isoformat() + "Z"})


# ── Graceful shutdown ─────────────────────────────────────────────────────────

def handle_shutdown(signum, frame):
    log.info("Received shutdown signal %d — shutting down gracefully", signum)
    sys.exit(0)


signal.signal(signal.SIGTERM, handle_shutdown)
signal.signal(signal.SIGINT, handle_shutdown)


# ── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    debug = os.environ.get("FLASK_ENV") == "development"
    log.info("Starting SecureForge Python Example on port %d", port)
    app.run(
        host="0.0.0.0",
        port=port,
        debug=debug,
        threaded=True,
    )
