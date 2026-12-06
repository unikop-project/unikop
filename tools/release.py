#!/usr/bin/env python3
"""Build the files of a GitHub release from the current commit.

    python3 tools/release.py [--tag v0.1.0-beta.1] [--repo owner/name] [--out dist]
    python3 tools/release.py --dev [--out dist]     a test build from dev: unikop-<version>-dev.<commit>.zip

Writes into --out:
    unikop-<version>.tar.gz   the code (git archive, folder unikop/), what install.sh installs
    install.sh                the installer with this release's repository, version and archive hash filled in
    SHA256SUMS                hashes of both
    NOTES.md                  the CHANGELOG entry of this version and how to install it

The version is unikop.__version__; a --tag must name the same version, and CHANGELOG.md must have
an entry for it. Run by .github/workflows/release.yml on a pushed tag; locally it is a dry run.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# SemVer with an optional pre-release: 0.1.0, 0.1.0-beta.1, 1.2.3-rc.2
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-(alpha|beta|rc)\.(0|[1-9]\d*))?$")


class ReleaseError(Exception):
    pass


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def version():
    m = re.search(r'^__version__ = "([^"]+)"$', read("unikop/__init__.py"), re.M)
    if not m:
        raise ReleaseError("unikop/__init__.py: no __version__")
    v = m.group(1)
    if not VERSION_RE.match(v):
        raise ReleaseError("version %r is not MAJOR.MINOR.PATCH[-alpha|beta|rc.N]" % v)
    return v


def is_prerelease(v):
    return "-" in v


def changelog_entry(v, text=None):
    """The body of the CHANGELOG section `## [v] — date`, without the heading."""
    text = read("CHANGELOG.md") if text is None else text
    m = re.search(r"^## \[%s\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)" % re.escape(v), text, re.M | re.S)
    if not m or not m.group(1).strip():
        raise ReleaseError("CHANGELOG.md has no entry for %s" % v)
    return m.group(1).strip() + "\n"


def bake_installer(text, repo, v, sha):
    """install.sh with REL_REPO, REL_VERSION and REL_SHA256 filled in."""
    for name, value in (("REL_REPO", repo), ("REL_VERSION", v), ("REL_SHA256", sha)):
        line = '%s=""' % name
        if text.count("\n" + line + "\n") != 1:
            raise ReleaseError("install.sh: expected exactly one line %s" % line)
        text = text.replace("\n" + line + "\n", '\n%s="%s"\n' % (name, value))
    return text


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def notes(v, repo, entry):
    base = "https://github.com/%s/releases/download/v%s" % (repo, v)
    beta = ("\n> Бета-версия. Проверено на UDM SE (UniFi OS 6.1.7) с UniFi Network 11.1.61; может содержать ошибки. "
            "Сообщайте о них в Issues — шаблон подскажет, что приложить.\n" if is_prerelease(v) else "")
    return """%s
## Установка

На шлюзе по SSH, от root:

```sh
curl -fsSL %s/install.sh | sh
```

Установщик скачает `unikop-%s.tar.gz` этого релиза и сверит его SHA-256. Обновление — та же команда с новой версией: ключи и настройки сохраняются.

Проверка до установки (ничего не ставит):

```sh
cd /tmp && curl -fsSLO %s/unikop-%s.tar.gz && tar -xzf unikop-%s.tar.gz && python3 unikop/tools/preflight.py
```

## Изменения

%s""" % (beta, base, v, base, v, v, entry)


def build(out, repo, tag=None):
    """From the checked-out commit: the archive is HEAD, the version, CHANGELOG and installer come from the
    working tree, so it must be clean of edits to them."""
    v = version()
    if tag is not None and tag != "v" + v:
        raise ReleaseError("tag %s does not match the version in unikop/__init__.py (v%s)" % (tag, v))
    entry = changelog_entry(v)
    os.makedirs(out, exist_ok=True)
    tarball = os.path.join(out, "unikop-%s.tar.gz" % v)
    subprocess.run(["git", "-C", ROOT, "archive", "--format=tar.gz", "--prefix=unikop/", "-o",
                    os.path.abspath(tarball), "HEAD"], check=True)
    sha = sha256(tarball)
    installer = os.path.join(out, "install.sh")
    with open(installer, "w", encoding="utf-8") as f:
        f.write(bake_installer(read("install.sh"), repo, v, sha))
    os.chmod(installer, 0o755)
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for p in (tarball, installer):
            f.write("%s  %s\n" % (sha256(p), os.path.basename(p)))
    with open(os.path.join(out, "NOTES.md"), "w", encoding="utf-8") as f:
        f.write(notes(v, repo, entry))
    return {"version": v, "prerelease": is_prerelease(v), "tarball": tarball, "sha256": sha}


def dev_zip(out):
    """A zip of HEAD to try on a gateway before a release; the commit in its name tells builds apart."""
    v = version()
    sha = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"], check=True, stdout=subprocess.PIPE,
                         universal_newlines=True).stdout.strip()
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, "unikop-%s-dev.%s.zip" % (v, sha))
    subprocess.run(["git", "-C", ROOT, "archive", "--format=zip", "--prefix=unikop/", "-o", os.path.abspath(path), "HEAD"],
                   check=True)
    # the same marker the panel's dev channel writes: an installed test build knows its commit
    full, date = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H %cI", "HEAD"], check=True,
                                stdout=subprocess.PIPE, universal_newlines=True).stdout.split()
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr("unikop/unikop/BUILD.json", json.dumps({"channel": "dev", "commit": full, "date": date}) + "\n")
    digest = sha256(path)
    with open(path + ".sha256", "w") as f:
        f.write("%s  %s\n" % (digest, os.path.basename(path)))
    return path, digest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tag", help="the pushed tag; must be v<version>")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "unikop-project/unikop"))
    ap.add_argument("--out", help="default: dist/release, or dist with --dev")
    ap.add_argument("--dev", action="store_true", help="only a test zip of HEAD, named with its commit")
    a = ap.parse_args(argv)
    if a.dev:
        path, digest = dev_zip(a.out or os.path.join(ROOT, "dist"))
        print("%s (sha256 %s)" % (path, digest))
        return 0
    try:
        r = build(a.out or os.path.join(ROOT, "dist", "release"), a.repo, a.tag)
    except ReleaseError as e:
        print("release: " + str(e), file=sys.stderr)
        return 1
    print("unikop %s%s: %s (sha256 %s)" % (r["version"], " (pre-release)" if r["prerelease"] else "",
                                           r["tarball"], r["sha256"]))
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write("version=%s\nprerelease=%s\n" % (r["version"], str(r["prerelease"]).lower()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
