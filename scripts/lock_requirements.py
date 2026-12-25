"""Khóa phiên bản đúng các thư viện trong requirements.txt và phụ thuộc của chúng."""
import importlib.metadata as md
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+")


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def main():
    with open(os.path.join(ROOT, "requirements.txt"), encoding="utf-8") as f:
        pending = [NAME_RE.match(line).group(0) for line in f if line.strip()]

    locked = {}
    while pending:
        name = pending.pop()
        key = normalize(name)
        if key in locked:
            continue
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            continue
        locked[key] = dist.version
        for requirement in dist.requires or []:
            # Bỏ các phụ thuộc tùy chọn (extra); giữ các phụ thuộc theo nền tảng
            if "extra ==" not in requirement:
                pending.append(NAME_RE.match(requirement).group(0))

    with open(os.path.join(ROOT, "requirements-lock.txt"), "w", encoding="utf-8") as f:
        f.writelines(f"{name}=={version}\n" for name, version in sorted(locked.items()))
    print(f"Đã khóa {len(locked)} thư viện")


if __name__ == "__main__":
    main()
