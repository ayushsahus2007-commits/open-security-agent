"""Instala as skills deste pacote no projeto indicado."""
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
    parser.add_argument("cliente", choices=(*TARGETS, "ambos"), default="ambos", nargs="?")
    parser.add_argument("--projeto", type=Path, default=Path.cwd())
    args = parser.parse_args()
    project = args.projeto.resolve()
    if not project.is_dir():
        parser.error("A pasta do projeto precisa existir.")
    base = Path(__file__).resolve().parents[1] / "skills"
    skills = sorted(p for p in base.iterdir() if (p / "SKILL.md").is_file())
    if not skills:
        parser.error("O pacote não contém skills.")
    targets = ("codex", "claude") if args.cliente == "ambos" else (args.cliente,)
    pending = []
    for client in targets:
        parent = project / TARGETS[client]
        destination = parent / "skills"
        if parent.is_symlink() or destination.is_symlink():
            parser.error(f"A pasta {destination} é um link simbólico. Use uma pasta do projeto.")
        for skill in skills:
            target = destination / skill.name
            if target.exists() or target.is_symlink():
                if not identical(skill, target):
                    parser.error(f"Já existe uma versão diferente em {target}.")
            else:
                pending.append((skill, target))
    for source, target in pending:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target)
    print(f"{len(skills)} skills disponíveis por cliente em {project}.")


if __name__ == "__main__":
    main()
