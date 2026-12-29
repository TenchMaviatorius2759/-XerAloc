#!/usr/bin/env python3
"""Extract all embedded GZIP streams from an APK to a local directory."""
import argparse
from pathlib import Path, PurePosixPath
import gzip
import json
import zipfile

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("apk", type=Path)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    with zipfile.ZipFile(args.apk) as z:
        for name in z.namelist():
            member = PurePosixPath(name)
            if member.is_absolute() or ".." in member.parts:
                raise ValueError(f"Unsafe archive path: {name}")
            data = z.read(name)
            if data.startswith(b"\x1f\x8b"):
                decoded = gzip.decompress(data)
                target = args.out.joinpath(*member.parts)
                target = target.with_name(target.name + ".decompressed")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(decoded)
                results.append({"original": name, "bytes": len(decoded), "output": str(target)})
    print(json.dumps(results, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
