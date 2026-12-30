"""Match a GitHub draft to the exact files checked in the release job."""
import hashlib
import json
from pathlib import Path
import sys


def verify_draft(release, tag, dist):
    release_id = release["databaseId"]
    if (release["isDraft"] is not True or release["tagName"] != tag
            or type(release_id) is not int or release_id <= 0):
        raise ValueError("Expected a draft for the triggering tag")

    files = [dist / "checksums.txt", *dist.glob("*.zip"), *dist.glob("*.tar.gz")]
    expected = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    assets = release["assets"]
    actual = {a["name"]: a["digest"] for a in assets if a["state"] == "uploaded"}
    if len(expected) < 2 or len(assets) != len(expected) or actual != expected:
        raise ValueError("Draft uploads differ from the verified archives and checksums")
    return release_id


if __name__ == "__main__":
    print(verify_draft(json.load(sys.stdin), sys.argv[1], Path("dist")))
