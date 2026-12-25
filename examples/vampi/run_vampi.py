"""Start a local VAmPI checkout safely, for the FPR protocol (docs/fpr-protocol.md).

VAmPI's own ``app.py`` binds 0.0.0.0 with Flask debug on, which exposes the Werkzeug
debugger to the network. This launcher runs the same app on 127.0.0.1 with debug off.

    python examples/vampi/run_vampi.py --vampi-dir PATH --variant fixed --port 5001

Run it with the Python environment that has VAmPI's requirements installed.
"""

import argparse
import os
import sys
from pathlib import Path

VARIANTS = {"vulnerable": "1", "fixed": "0"}
LIFETIME = "3600"  # seconds a VAmPI login token stays valid


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vampi-dir", type=Path, required=True)
    parser.add_argument("--variant", choices=sorted(VARIANTS), required=True)
    parser.add_argument("--port", type=int, default=5001)
    args = parser.parse_args()

    # VAmPI reads these when its modules are imported.
    os.environ["vulnerable"] = VARIANTS[args.variant]  # noqa: SIM112 - VAmPI reads lower case
    os.environ["tokentimetolive"] = LIFETIME  # noqa: SIM112
    vampi = args.vampi_dir.resolve()
    os.chdir(vampi)
    sys.path.insert(0, str(vampi))
    # Import config first: its routes import ``app``, which imports config back.
    from config import vuln_app  # type: ignore[import-not-found]

    print(f"VAmPI variant={args.variant} on http://127.0.0.1:{args.port}", flush=True)
    vuln_app.run(host="127.0.0.1", port=args.port, debug=False)


if __name__ == "__main__":
    main()
