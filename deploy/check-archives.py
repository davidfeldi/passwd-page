"""Check the local release archives before making a draft public."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(binary, *args):
    return subprocess.check_output([binary, *args], timeout=10, text=True).strip()


def check_server(binary, tmp):
    env = {"PATH": os.environ["PATH"]}
    server = subprocess.Popen(
        [binary, "-bind", "127.0.0.1", "-port", "0", "-db", tmp / "smoke.db"],
        env=env, stderr=subprocess.PIPE, text=True,
    )
    try:
        for line in server.stderr:
            match = re.search(r"server listening.*addr=(127\.0\.0\.1:\d+)", line)
            if match:
                origin = "http://" + match[1]
                break
        else:
            raise RuntimeError("Packaged server failed to start")
        for route, html in [("/", "index.html"), ("/share", "share.html"), ("/s/test", "200.html")]:
            with urllib.request.urlopen(origin + route, timeout=5) as response:
                require(response.read() == (Path("frontend/build") / html).read_bytes(),
                        "Embedded HTML does not match build for " + route)
        with urllib.request.urlopen(origin + "/ready", timeout=5) as response:
            require(response.status == 200, "Packaged store unavailable")
    finally:
        server.terminate()
        server.wait(timeout=15)
    require(server.returncode == 0, "Packaged server failed to stop")


def verify(version, host, tmp):
    dist = Path("dist")
    hashes = dict(line.split()[::-1] for line in (dist / "checksums.txt").read_text().splitlines())
    platforms = ["linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64", "windows_amd64"]
    groups = {"passwd-page": ["passwd-page"], "passwd-mcp": ["passwd-mcp"],
              "passwd": ["passwd-page", "passwd-mcp"], "passwd-server": ["passwd-server"]}
    for group, names in groups.items():
        for platform in ([host] if group == "passwd-server" else platforms):
            windows = platform.startswith("windows")
            suffix = ".zip" if windows else ".tar.gz"
            filename = f"{group}_{version}_{platform}{suffix}"
            archive = dist / filename
            require(hashlib.sha256(archive.read_bytes()).hexdigest() == hashes[filename], filename)
            with (zipfile.ZipFile(archive) if windows else tarfile.open(archive)) as package:
                for name in names:
                    if windows:
                        require(package.getinfo(name + ".exe").file_size > 0, filename)
                        continue
                    member = package.getmember(name)
                    require(member.isfile() and member.mode & 0o111, filename)
                    if platform != host:
                        continue
                    binary = tmp / name
                    binary.write_bytes(package.extractfile(member).read())
                    binary.chmod(0o700)
                    flag = "version" if name == "passwd-page" else "--version"
                    require(run(binary, flag) == version, "Version mismatch in " + filename)
                    if name == "passwd-server":
                        check_server(binary, tmp)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        verify(sys.argv[1], "linux_amd64", Path(directory))
    print("Release archives, native versions, readiness and embedded pages verified.")
