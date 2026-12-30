import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile


TARGETS = (
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
)
COMMANDS = ("spear-server", "spear-exit")
ROOT = Path(__file__).resolve().parents[1]


def package(binary, source, archive, target_os):
    files = (binary, source / f"{source.name}.yaml", source / "Caddyfile")
    if target_os == "windows":
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for path in files:
                output.write(path, path.name)
        return

    def permissions(member):
        member.mode = 0o755 if member.name == binary.name else 0o644
        member.uid = member.gid = 0
        member.uname = member.gname = "root"
        return member

    with tarfile.open(archive, "w:gz") as output:
        for path in files:
            output.add(path, arcname=path.name, filter=permissions)


def main():
    parser = argparse.ArgumentParser(description="Build SPEAR binary packages and SHA-256 checksums.")
    parser.add_argument("output", type=Path, help="Directory for the release assets")
    output = parser.parse_args().output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    checksums = []

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        for target_os, arch in TARGETS:
            env = dict(os.environ, GOOS=target_os, GOARCH=arch, CGO_ENABLED="0")
            for command in COMMANDS:
                print(f"Building {command} for {target_os}/{arch}", flush=True)
                binary = work / (f"{command}.exe" if target_os == "windows" else command)
                subprocess.run(
                    ["go", "build", "-mod=readonly", "-trimpath", "-o", str(binary), f"./{command}"],
                    check=True,
                    cwd=ROOT,
                    env=env,
                )
                extension = "zip" if target_os == "windows" else "tar.gz"
                archive = output / f"{command}_{target_os}_{arch}.{extension}"
                package(binary, ROOT / command, archive, target_os)
                with archive.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                checksums.append(f"{digest}  {archive.name}\n")

    (output / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
