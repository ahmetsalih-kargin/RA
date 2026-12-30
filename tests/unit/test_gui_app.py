"""The web panel's page logic (gui/static/app.js) in a fake browser, with node."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

DRIVER = Path(__file__).with_name("gui_app_driver.js")
SCENARIOS = re.findall(r"^  async (\w+)\(\) \{", DRIVER.read_text(encoding="utf-8"), re.M)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
@pytest.mark.parametrize("scenario", SCENARIOS)
def test_page(repo_root, scenario):
    static = repo_root / "gui" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    brand = re.search(r'id="brandInput"[^>]* value="([^"]*)"', html).group(1)
    result = subprocess.run(["node", str(DRIVER), str(static / "app.js"), scenario, brand],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert result.returncode == 0, result.stderr


def test_every_text_and_element_exists(repo_root):
    """A missing one shows its key, or stops the whole script."""
    static = repo_root / "gui" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    script = (static / "app.js").read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    assert set(re.findall(r'getElementById\("([^"]+)"\)', script)) - ids == set()
    used = set(re.findall(r'\bt\("([^"]+)"\)', script)) | set(re.findall(r'data-i18n(?:-placeholder)?="([^"]+)"', html))
    used |= {"notice.login", "notice.reload", "notice.down"}
    turkish, english = script.split("\n    en: {", 1)
    for texts in (turkish, english.split("// ----", 1)[0]):
        assert used - set(re.findall(r'^ +"([^"]+)":', texts, re.M)) == set()
