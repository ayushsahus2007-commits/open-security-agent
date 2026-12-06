"""Regenerate skill reference files from their knowledge notes.

A skill bundles copies of notes so it works when installed without the catalog.
A reference named `<domain>-<stem>.md` is the body of `knowledge/<domain>/<stem>.md`
without its front matter. Run with --check to fail when a copy is stale.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def body(note):
    text = note.read_text(encoding="utf-8")
    if text.startswith("---\n"):
        text = text.split("---\n", 2)[2]
    return text.lstrip("\n")


def pairs():
    domains = sorted((p.name for p in (ROOT / "knowledge").iterdir() if p.is_dir()), key=len, reverse=True)
    for reference in sorted((ROOT / "skills").glob("*/references/*.md")):
        for domain in domains:
            if reference.name.startswith(domain + "-"):
                note = ROOT / "knowledge" / domain / reference.name[len(domain) + 1:]
                if note.is_file():
                    yield reference, note
                break


def main():
    check = "--check" in sys.argv[1:]
    stale = []
    for reference, note in pairs():
        expected = body(note)
        if reference.read_text(encoding="utf-8") != expected:
            stale.append(reference.relative_to(ROOT).as_posix())
            if not check:
                reference.write_text(expected, encoding="utf-8", newline="\n")
    if check and stale:
        sys.exit("Stale skill references (run python tools/sync_skill_references.py): " + ", ".join(stale))
    print(f"{'Checked' if check else 'Synced'} {sum(1 for _ in pairs())} skill references, {len(stale)} {'stale' if check else 'updated'}.")


if __name__ == "__main__":
    main()
