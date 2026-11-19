"""Reproduce two known failures against the pinned, disposable Linux baseline."""

import argparse
import json
from pathlib import Path
import platform
import subprocess
import tempfile


BASELINE = "432d1abd98d3b0781602dcb5d4535048f5dca97c"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--go", default="go")
    args = parser.parse_args()
    repository = args.repository.resolve()
    if platform.system() != "Linux":
        parser.error("this reproduction record is for Linux only")
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repository, text=True
    ).strip()
    if head != BASELINE:
        parser.error("repository must be checked out at the documented baseline")
    subprocess.run(
        ["git", "diff", "--exit-code", "HEAD", "--", "go.mod", "go.sum", "internal"],
        cwd=repository, check=True, stdout=subprocess.DEVNULL,
    )
    source = Path(__file__).resolve().parent
    cases = [
        ("queued-cancellation", "internal/pairedlink", "queued_cancel_test.go.txt",
         "TestProbeCancelledQueuedReadLeavesDeviceConnected",
         "request cancellation did not interrupt the wait"),
        ("fifo", "internal/agent", "fifo_test.go.txt",
         "TestFIFOsRejectedWithoutWaitingForWriter", "FIFO rejection waited for a writer"),
    ]
    results = []
    with tempfile.TemporaryDirectory(prefix="devicebridge-baseline-probes-") as temporary:
        overlay = Path(temporary) / "overlay.json"
        for name, package, fixture, test, expected in cases:
            target = repository / package / "baseline_probe_linux_test.go"
            overlay.write_text(json.dumps({"Replace": {str(target): str(source / fixture)}}))
            command = [args.go, "test", "-overlay=" + str(overlay), "-race",
                       "-count=1", "-run", "^" + test + "$", "-timeout=20s", "./" + package]
            run = subprocess.run(command, cwd=repository, capture_output=True, text=True, timeout=45)
            output = run.stdout + run.stderr
            reproduced = run.returncode == 1 and expected in output
            results.append({"case": name, "test_exit_code": run.returncode,
                            "expected_failure_reproduced": reproduced, "output": output})
    print(json.dumps({"baseline_commit": head, "scope": "synthetic Linux fixtures only",
                      "results": results}, indent=2))
    return 0 if all(item["expected_failure_reproduced"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
