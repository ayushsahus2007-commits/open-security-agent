"""Install bundled skills into a project."""
import argparse
import filecmp
import shutil
from pathlib import Path


TARGETS = {"codex": ".agents", "claude": ".claude", "antigravity": ".agents", "deepseek": ".dsh"}


def identical(source, target):
    if target.is_symlink() or not target.is_dir():
        return False
    if any(path.is_symlink() for path in target.rglob("*")):
        return False
    original = {p.relative_to(source) for p in source.rglob("*") if p.is_file()}
    installed = {p.relative_to(target) for p in target.rglob("*") if p.is_file()}
    return original == installed and all(
        filecmp.cmp(source / path, target / path, shallow=False) for path in original
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=lambda value: "both" if value == "ambos" else value, choices=(*TARGETS, "both"), default="both", nargs="?")
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--projeto", dest="project", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    project = args.project.resolve()
    if not project.is_dir():
        parser.error("The project directory must exist.")
    base = Path(__file__).resolve().parents[1] / "skills"
    skills = sorted(p for p in base.iterdir() if (p / "SKILL.md").is_file())
    if not skills:
        parser.error("The package has no skills.")
    targets = ("codex", "claude") if args.client == "both" else (args.client,)
    pending = []
    for client in targets:
        parent = project / TARGETS[client]
        destination = parent / "skills"
        if parent.is_symlink() or destination.is_symlink():
            parser.error(f"{destination} is a symbolic link. Use a directory inside the project.")
        for skill in skills:
            target = destination / skill.name
            if target.exists() or target.is_symlink():
                if not identical(skill, target):
                    parser.error(f"A different version already exists in {target}.")
            else:
                pending.append((skill, target))
    for source, target in pending:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target)
    print(f"Installed or verified {len(skills)} skills per client in {project}.")


if __name__ == "__main__":
    main()
