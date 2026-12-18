#!/usr/bin/env python3
"""Check the arm64 architecture and minimum macOS of a Timbre build.

Keep the historical filename for the existing build and Daily workflows.
Usage: python3 -I scripts/check-universal.py <executable | Timbre.app | signed .mcpb | signed .zip>...
"""
from pathlib import Path
import plistlib
import re
import runpy
import sys

CHECK = runpy.run_path(str(Path(__file__).with_name("check-release-app.py")))


def check(path):
    if path.suffix in (".mcpb", ".zip"):
        match = re.fullmatch(r"[tT]imbre-([0-9]+\.[0-9]+\.[0-9]+)\.(?:mcpb|zip)", path.name)
        if not match:
            sys.exit(f"{path}: expected a named release archive")
        return CHECK["check"](path, match[1])
    info = None
    version = None
    if path.is_dir():
        info = plistlib.loads((path / "Contents" / "Info.plist").read_bytes())
        if not isinstance(info, dict):
            sys.exit("invalid Info.plist")
        version = info.get("CFBundleShortVersionString")
        if not version or version != info.get("CFBundleVersion"):
            sys.exit("inconsistent app version")
        path = path / "Contents" / "MacOS" / "timbre"
    else:
        # Bare executable in CI. The public check always has a bundle.
        version = plistlib.loads((Path(__file__).resolve().parents[1] / "Info.plist").read_bytes())["CFBundleVersion"]
    with path.open("rb") as f:
        # Only the Mach-O header and load commands are inspected.
        CHECK["platform"](f.read(1 << 20), info, version)
    return f"Apple Silicon (arm64), macOS {CHECK['minimum'](version)}.0"


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for argument in sys.argv[1:]:
        try:
            print(f"{argument}: {check(Path(argument))}")
        except Exception as error:
            sys.exit(f"{argument}: refused: {error}")
