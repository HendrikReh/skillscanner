#!/usr/bin/env python3
"""Writes packages.txt, the exact Debian packages of the guest system. Only for developers.

Checks the signature of Debian's release file, then the sum of the package list, and takes the sums
of the packages from there. Needs gpg. Afterwards, build the system and note its sum in image.rs.

    python3 pin.py FOLDER       a folder for the downloaded lists
"""

import lzma
import hashlib
import os
import re
import subprocess
import sys
import urllib.request

MIRROR = "https://deb.debian.org/debian"
# From https://ftp-master.debian.org/keys.html, for Debian 13.
KEY = "04B54C3CDCA79751B16BC6B5225629DF75B188BD"
KEYS = [f"https://ftp-master.debian.org/keys/archive-key-{number}.asc" for number in (12, 13)]

WANTED = """
linux-image-cloud-arm64 kmod nftables iproute2
bash dash zsh coreutils findutils grep sed mawk tar gzip bzip2 xz-utils unzip zip diffutils patch
util-linux mount procps hostname less file bsdutils ncurses-bin libc-bin perl-base
python3 python3-yaml python3-requests nodejs git curl wget openssl jq make sqlite3 ripgrep
""".split()

# What they only need for package scripts, or for something that a trial does not do.
UNWANTED = """
initramfs-tools linux-initramfs-tool dracut linux-base debconf debconf-2.0 cdebconf init-system-helpers
systemd systemd-sysv udev perl perl-modules-5.40 libperl5.40 liberror-perl dpkg install-info
ca-certificates python3-certifi media-types mailcap mime-support tzdata adduser passwd
git-man node-corepack gawk base-files gcc-14-base sensible-utils login login.defs sysvinit-utils zsh-common libcap2-bin publicsuffix
""".split()


def fetch(url, folder):
    path = os.path.join(folder, os.path.basename(url))
    if not os.path.exists(path):
        with urllib.request.urlopen(url, timeout=120) as answer, open(path, "wb") as file:
            file.write(answer.read())
    return path


def signed_text(folder):
    home = os.path.join(folder, "gnupg")
    os.makedirs(home, mode=0o700, exist_ok=True)
    gpg = ["gpg", "--homedir", home, "--batch", "--quiet"]
    subprocess.run([*gpg, "--import", *(fetch(key, folder) for key in KEYS)], check=True)
    release = fetch(f"{MIRROR}/dists/stable/InRelease", folder)
    done = subprocess.run([*gpg, "--status-fd", "2", "--decrypt", release], capture_output=True, check=False)
    signers = re.findall(r"^\[GNUPG:\] VALIDSIG .* ([0-9A-F]{40})$", done.stderr.decode(), re.M)
    if KEY not in signers:
        sys.exit("The release file has no valid signature of Debian 13.")
    # Only this text was signed, not the whole file.
    return done.stdout.decode()


def packages(folder):
    release = signed_text(folder)
    name = "main/binary-arm64/Packages.xz"
    size, wanted = None, None
    for line in release.split("\nSHA256:\n")[1].splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] == name:
            wanted, size = fields[0], int(fields[1])
    with open(fetch(f"{MIRROR}/dists/stable/{name}", folder), "rb") as file:
        data = file.read()
    if len(data) != size or hashlib.sha256(data).hexdigest() != wanted:
        sys.exit("The package list has another sum than the release file says.")
    out = {}
    for block in lzma.decompress(data).decode().split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M))
        if fields:
            out[fields["Package"]] = fields
    return re.search(r"^Version: (.*)$", release, re.M)[1], out


def main():
    version, known = packages(sys.argv[1])
    offered = {}
    for name, fields in known.items():
        for other in fields.get("Provides", "").split(","):
            if other.strip():
                offered.setdefault(other.split()[0], []).append(name)
    chosen, waiting = {}, list(WANTED)
    while waiting:
        name = waiting.pop(0)
        if name in chosen or name in UNWANTED:
            continue
        fields = known[name]
        chosen[name] = fields
        for needed in f"{fields.get('Pre-Depends', '')},{fields.get('Depends', '')}".split(","):
            choices = [choice.split()[0].split(":")[0] for choice in needed.split("|") if choice.strip()]
            if not choices or any(choice in UNWANTED or choice in chosen for choice in choices):
                continue
            real = next((choice for choice in choices if choice in known), None)
            real = real or next((offered[choice][0] for choice in choices if choice in offered), None)
            if real is None:
                sys.exit(f"{name} needs {needed}, and nothing offers it.")
            waiting.append(real)
    lines = [f"{f['SHA256']} {f['Size']} {f['Filename']}" for _, f in sorted(chosen.items())]
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "packages.txt")
    with open(here, "w", encoding="utf-8") as file:
        file.write(f"# Debian {version}, written by pin.py. SHA-256, size and place of each package.\n")
        file.write("\n".join(lines) + "\n")
    size = sum(int(fields["Size"]) for fields in chosen.values())
    unpacked = sum(int(fields.get("Installed-Size", 0)) for fields in chosen.values())
    print(f"{len(lines)} packages, {size / 1e6:.0f} MB, unpacked about {unpacked / 1000:.0f} MB")
    for name, fields in sorted(chosen.items(), key=lambda entry: -int(entry[1]["Size"]))[:14]:
        print(f"  {int(fields['Size']) / 1e6:6.1f} MB  {name}")


main()
