#!/usr/bin/env python3
"""Build an isolated Go probe and run the maintained-provider experiment."""
import os
from pathlib import Path
import subprocess
import tempfile

directory = Path(__file__).resolve().parent
root = directory.parents[2]
with tempfile.TemporaryDirectory(prefix="devicebridge-idp-driver-") as scratch:
    executable = Path(scratch) / "bridgeprobe"
    subprocess.run(
        [os.environ.get("GO", "go"), "build", "-race", "-buildvcs=false", "-o", str(executable),
         "./experiments/identity/oidc-provider/bridgeprobe"],
        cwd=root, check=True, timeout=120,
    )
    environment = dict(os.environ)
    environment["DEVICEBRIDGE_IDP_PROBE"] = str(executable)
    subprocess.run(["node", "probe.mjs"], cwd=directory, env=environment, check=True, timeout=90)
