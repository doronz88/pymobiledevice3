import re
from pathlib import Path

from apple_symbols import DEMANGLE_ENVVAR
from pycrashreport.crash_report import SERVER_ENVVAR

ROOT = Path(__file__).parents[1]
GUIDE = ROOT / "docs" / "guides" / "environment-variables.md"


def test_every_environment_variable_is_in_the_guide() -> None:
    names = {DEMANGLE_ENVVAR, SERVER_ENVVAR}
    for file in (ROOT / "pymobiledevice3").rglob("*.py"):
        code = file.read_text(encoding="utf-8")
        names.update(re.findall(r"\bPYMOBILEDEVICE3_[A-Z0-9_]+", code))
        names.update(re.findall(r"""\bos\.(?:getenv\(|environ(?:\.get\(|\[))\s*["'](\w+)""", code))
    assert "SUDO_USER" in names  # what is read by its literal name is found too

    guide = GUIDE.read_text(encoding="utf-8")
    assert [name for name in sorted(names) if f"`{name}`" not in guide] == []
