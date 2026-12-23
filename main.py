"""Usage: python main.py <ip>"""
import logging
import sys

import requests

from analyze import analyze
from banner import show_banner, spinner
from collect import fetch


def main() -> int:
    logging.basicConfig(
        filename="app.log", encoding="utf-8", level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for name in ("__main__", "collect", "analyze"):
        logging.getLogger(name).setLevel(logging.INFO)

    if len(sys.argv) != 2:
        print("Usage: python main.py <ip>")
        return 2
    show_banner()
    try:
        with spinner("Asking Shodan..."):
            host = fetch(sys.argv[1])
        if host is None:
            print("Shodan has no data (this does not mean the host is safe).")
            return 0
        with spinner("Local model is thinking..."):
            result = analyze(host)
    except (ValueError, KeyError, requests.RequestException) as error:
        logging.getLogger(__name__).error("Run failed: %s", error)
        print(f"Error: {error}")
        return 1

    print(f"Ports: {host['ports']}\nCVEs (unverified): {host['vulns']}")
    print(f"Risk: {result['risk']}\n{result['summary']}")
    print("Based on passive Shodan data only. Low risk does not mean safe.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
