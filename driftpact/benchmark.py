"""Measure direct and proxied synthetic traffic on loopback."""

import argparse
import json
import math
import tempfile
import threading
from pathlib import Path
from time import perf_counter
from urllib.request import urlopen

from .__main__ import demo_server


def request_ms(url):
    start = perf_counter()
    with urlopen(url, timeout=5) as response:
        response.read()
    return (perf_counter() - start) * 1000


def summary(samples):
    ordered = sorted(samples)
    return {f"p{percentile}_ms": round(ordered[math.ceil(len(ordered) * percentile / 100) - 1], 3)
            for percentile in (50, 95, 99)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=200, help="Sample count per path")
    args = parser.parse_args()
    if args.requests < 1:
        parser.error("--requests must be positive")
    with tempfile.TemporaryDirectory(prefix="driftpact-bench-") as directory:
        with demo_server(Path(directory), 0, Path(__file__).with_name("policy.demo.json")) as proxy:
            thread = threading.Thread(target=proxy.serve_forever)
            thread.start()
            try:
                route = proxy.routes["/proxy/loan/record"]
                paths = {
                    "direct": f"http://127.0.0.1:{route.upstream_port}{route.upstream_path}",
                    "proxied": f"http://127.0.0.1:{proxy.server_port}{route.endpoint}",
                }
                for _ in range(10):
                    for url in paths.values():
                        request_ms(url)
                samples = {name: [] for name in paths}
                names = list(paths)
                for index in range(args.requests):
                    for name in names if index % 2 == 0 else reversed(names):
                        samples[name].append(request_ms(paths[name]))
                proxy.inspector.pending.join()
                result = {
                    "requests_per_path": args.requests,
                    "concurrent_clients": 1,
                    "target": "synthetic loan service on loopback",
                    "direct": summary(samples["direct"]),
                    "proxied": summary(samples["proxied"]),
                    "inspection": proxy.inspector.status(),
                }
                print(json.dumps(result, indent=2))
            finally:
                proxy.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
