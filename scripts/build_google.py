"""Build the Google ruleset from the complete v2fly Google category tree."""
from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
import re
from zipfile import ZipFile

from .convert import convert_file
from .source_utils import sha

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_NAME = "google-v2fly.zip"
SOURCE_URL = "https://codeload.github.com/v2fly/domain-list-community/zip/refs/heads/master"


def resolve_google(archive: ZipFile) -> tuple[set[str], list[str]]:
    roots = [name.removesuffix("google") for name in archive.namelist()
             if name.endswith("/data/google")]
    if len(roots) != 1:
        raise ValueError("Expected one v2fly Google data root")
    prefix = roots[0]
    resolved: dict[str, set[str]] = {}
    visiting: set[str] = set()

    def resolve(name: str) -> set[str]:
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            raise ValueError(f"Invalid v2fly include name: {name}")
        if name in visiting:
            raise ValueError(f"Cyclic v2fly include: {name}")
        if name in resolved:
            return resolved[name]
        try:
            info = archive.getinfo(prefix + name)
        except KeyError as error:
            raise ValueError(f"Missing v2fly include: {name}") from error
        if info.file_size > 2 * 1024 * 1024:
            raise ValueError(f"Oversized v2fly category: {name}")

        visiting.add(name)
        rules: set[str] = set()
        for raw in archive.read(info).decode("utf-8-sig").splitlines():
            line = re.split(r"\s+#", raw.strip(), maxsplit=1)[0]
            if not line or line.startswith("#"):
                continue
            if line.startswith("include:"):
                rules.update(resolve(line.removeprefix("include:")))
            else:
                rules.add(line)
        if not rules:
            raise ValueError(f"Empty v2fly category: {name}")
        visiting.remove(name)
        resolved[name] = rules
        return rules

    return resolve("google"), sorted(resolved)


def build(root: Path = ROOT) -> dict:
    cache = root / "build"
    archive_data = (cache / ARCHIVE_NAME).read_bytes()
    with ZipFile(BytesIO(archive_data)) as archive:
        rules, categories = resolve_google(archive)
    source = cache / "google-v2fly.txt"
    source.write_text("".join(line + "\n" for line in sorted(rules)), encoding="utf-8", newline="\n")
    staging = cache / "Google.list"
    stats = convert_file(source, staging, cache / "unsupported-google-v2fly.txt", strict=True)
    if stats.final_rules < 500:
        raise ValueError("Google ruleset is below the expected minimum of 500 rules")

    path = "Google/Google.list"
    output = root / "rules" / path
    data = staging.read_bytes()
    report = {
        "source": {"url": SOURCE_URL, "sha256": sha(archive_data), "bytes": len(archive_data)},
        "categories": categories,
        "domain_count": stats.final_rules,
        "skipped": [{"line": number, "reason": reason, "source_rule": rule}
                    for number, reason, rule in stats.unsupported_records],
        "outputs": {path: sha(data)},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    (root / "reports").mkdir(exist_ok=True)
    (root / "reports/google.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n",
    )
    return report


if __name__ == "__main__":
    build()
