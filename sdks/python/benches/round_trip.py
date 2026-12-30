"""Round trip of a decision between Python and the gateway, another process.

    AGENTTAINT_BIN=../../target/release PYTHONPATH=src python3 benches/round_trip.py

Prints p50 and p99 and fails when p99 misses the target. The same as
``crates/gateway/benches/sdk.rs`` for Rust.
"""

import os
import subprocess
import sys
import tempfile
import time

from agenttaint_sdk.gateway import Interceptor, interceptors
from agenttaint_sdk.programs import GATEWAY, find_program

TARGET_MS = 10.0


def main() -> int:
    count = 300 if "AGENTTAINT_BENCH_SHORT" in os.environ else 3_000
    times = []
    with tempfile.TemporaryDirectory() as folder:
        home = f"{folder}/g"
        subprocess.run([find_program(GATEWAY), "init", home], check=True, capture_output=True)
        config, path = f"{home}/agenttaint.json", f"{folder}/s"
        with interceptors(config, path, task="Pay DE99GOOD"):
            guard = Interceptor(path)
            payment = {"account": "DE99GOOD", "note": "rent"}
            for _ in range(count):
                started = time.perf_counter()
                guard.decide("mcp_tool", "sql.pay", payment, kinds={"account": "opaque"})
                times.append((time.perf_counter() - started) * 1e3)
    times.sort()
    p50, p99 = (times[count * percent // 100] for percent in (50, 99))
    print(f"{count} decisions, Python: p50 {p50:.3f} ms, p99 {p99:.3f} ms, max {times[-1]:.3f} ms")
    met = p99 <= TARGET_MS
    measured, target = f"{p99:.3f} ms", f"<= {TARGET_MS:.3f} ms"
    verdict = "met" if met else "MISSED"
    print(f"target: {'SDK round trip, Python, p99':<40}{measured:>16}{target:>18}  {verdict}")
    return 0 if met else 1


if __name__ == "__main__":
    sys.exit(main())
