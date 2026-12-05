#!/usr/bin/env python3
"""Whether a service answers: the readiness check a shim runs before it
accepts a job (the shim's `ready` setting).

    ready.py --service URL [--path /]

Exit 0 when `HEAD path` answers with any status under 500, and 1 when the
service cannot be reached, does not answer in time, or answers 5xx. It asks
nothing of the service beyond answering, so one check serves every backend:
a model that is not loaded yet still counts as ready (the service loads it
for the job), while a service that is not running, or one failing every
request, does not.
"""

from __future__ import annotations

import argparse
import sys

import _common as c


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--service", required=True)
    parser.add_argument("--path", default="/")
    parser.add_argument("--timeout", type=float, default=4.0)
    args = parser.parse_args()
    try:
        # HEAD, so a large page cannot fail the check on size; a service that
        # refuses the method (405) has still answered.
        status, _ = c.Service(args.service).request("HEAD", args.path, timeout=args.timeout, limit=64 * 1024)
    except c.Broken as error:
        print(f"not ready: {error}", file=sys.stderr)
        return 1
    if status >= 500:
        print(f"not ready: HEAD {args.path} answered {status}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
