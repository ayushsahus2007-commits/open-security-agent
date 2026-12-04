"""Include project evidence assets and plugin files in an installed wheel."""
from pathlib import Path
from shutil import copy2, copytree

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildPy(build_py):
    def run(self):
        super().run()
        source = Path(__file__).resolve().parent
        data = Path(self.build_lib) / "open_security_agent" / "_data"
        for group in ("examples", "knowledge", "architecture", "skills", "agents", "rules"):
            copytree(source / group, data / group, dirs_exist_ok=True)
        for hidden in (".claude/agents", ".codex/agents", ".cursor/rules"):
            copytree(source / hidden, data / hidden, dirs_exist_ok=True)
        (data / "assets").mkdir(parents=True, exist_ok=True)
        copy2(source / "assets" / "catalog.sqlite", data / "assets" / "catalog.sqlite")
        copy2(source / "plugin.json", data / "plugin.json")


setup(cmdclass={"build_py": BuildPy})
