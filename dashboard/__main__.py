"""Run the dashboard: .venv/bin/python -m dashboard [--port 8000]"""
import argparse

import uvicorn


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    # Localhost only: the API can start crawls and has no authentication.
    uvicorn.run("dashboard.server:app", host="127.0.0.1", port=args.port, log_level="info")


if __name__ == "__main__":
    main()
