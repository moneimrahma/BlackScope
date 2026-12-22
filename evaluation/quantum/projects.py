"""Write the fictional projects of one set to an empty folder.

A bundle is a text file. Each file in it starts with a line "-- path --" or
"-- path | how --". How is one of: crlf, bom, latin-1, base64, symlink TARGET,
mode OCTAL, or key ALGORITHM FORMAT. Keys are made with OpenSSL or OpenSSH each
time, so no private key is stored in the repository. {{repeat:N:text}} stands for
N copies of a text, in paths and in contents.
"""

import argparse
import base64
import re
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

HEADER = re.compile(r"^-- (.+?)(?: \| (.+))? --\n", re.M)
REPEAT = re.compile(r"\{\{repeat:([0-9]+):(.*?)\}\}", re.S)
SECRET = "outside/secret.py"  # noqa: S105


def expand(text):
    return REPEAT.sub(lambda match: match[2] * int(match[1]), text)


def bundles(folder):
    """Give the files of each project as path, how and unexpanded text."""
    for path in sorted(Path(folder).glob("*.txt")):
        parts = HEADER.split(path.read_text())
        if parts[0]:
            raise ValueError(f"{path.name}: text before the first file")
        rows = zip(parts[1::3], parts[2::3], parts[3::3], strict=True)
        yield (
            path.stem,
            [(expand(name), how or "plain", text) for name, how, text in rows],
        )


def run(*command):
    return subprocess.run(command, check=True, capture_output=True).stdout  # noqa: S603


def private_key(algorithm, form):
    name, _, size = algorithm.partition("-")
    with tempfile.TemporaryDirectory() as folder:
        path = f"{folder}/key"
        if form == "openssh":
            run("ssh-keygen", "-q", "-t", name, "-N", "", "-C", "", "-f", path)
            return Path(path).read_bytes()
        options = {
            "rsa": ["RSA", "-pkeyopt", f"rsa_keygen_bits:{size}"],
            "ec": ["EC", "-pkeyopt", f"ec_paramgen_curve:P-{size[1:]}"],
            "ed25519": ["ED25519"],
        }[name]
        run("openssl", "genpkey", "-algorithm", *options, "-out", path)
        if form == "pkcs8":
            return Path(path).read_bytes()
        if form == "encrypted":
            hide = ("-topk8", "-v2", "aes256", "-passout", "pass:fiction")
            return run("openssl", "pkcs8", "-in", path, *hide)
        if form in ("pkcs1", "sec1"):
            return run("openssl", "pkey", "-in", path, "-traditional")
    raise ValueError(f"Unknown key format {form}")


def content(how, text):
    kind, *rest = how.split()
    if kind == "key":
        return private_key(*rest)
    if kind == "base64":
        return base64.b64decode(text)
    text = expand(text)
    if kind == "crlf":
        return text.replace("\n", "\r\n").encode()
    if kind == "bom":
        return b"\xef\xbb\xbf" + text.encode()
    if kind == "latin-1":
        return text.encode("latin-1")
    if kind in ("plain", "mode"):
        return text.encode()
    raise ValueError(f"Unknown way to write a file: {how}")


def inside(target, project, name):
    """Refuse a path that leaves its project, directly or through a link."""
    path = target / project / name
    parts = PurePosixPath(name).parts
    if not parts or name.startswith("/") or ".." in (project, *parts):
        raise ValueError(f"Path outside of the project: {name}")
    if any(
        (target / project / parent).is_symlink()
        for parent in PurePosixPath(name).parents
    ):
        raise ValueError(f"Path through a link: {name}")
    return path


def write(folder, target):
    """Write every project of a set below an existing empty folder."""
    target = Path(target)
    if any(target.iterdir()):
        raise ValueError("The folder must be empty")
    outside = target / SECRET
    outside.parent.mkdir()
    outside.write_text("import hashlib\nMARK = hashlib.md5(b'outside').hexdigest()\n")
    names = []
    for project, files in bundles(folder):
        names.append(project)
        for name, how, text in files:
            path = inside(target, project, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            if how.startswith("symlink "):
                path.symlink_to(how.removeprefix("symlink "))
                continue
            with path.open("xb") as output:
                output.write(content(how, text))
            if how.startswith("mode "):
                path.chmod(int(how.removeprefix("mode "), 8))
    return names


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Write the projects of one set")
    parser.add_argument("set", type=Path, help="folder with bundles")
    parser.add_argument("target", type=Path, help="new folder for the projects")
    args = parser.parse_args()
    args.target.mkdir(mode=0o700)
    print("\n".join(write(args.set, args.target)))
