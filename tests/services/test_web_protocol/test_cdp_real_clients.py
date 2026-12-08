"""Drive the CDP bridge with the clients people actually use, on a real device.

Opt-in: needs node and `npm install` run once in `real_clients/`; skipped otherwise. The rest of
the CDP suite imitates what clients send, which is how it stayed green while Playwright's goto()
to another site, a throwing evaluate() and Puppeteer's type() were all broken.
"""

import asyncio
import shutil
from pathlib import Path

import pytest

from pymobiledevice3.lockdown import LockdownClient
from tests.services.test_web_protocol.test_cdp_server import cdp_server_with_safari_page

CLIENTS = Path(__file__).parent / "real_clients"
CLIENT_TIMEOUT = 180


@pytest.mark.parametrize("client", ["chrome-remote-interface", "playwright", "puppeteer"])
async def testp_cdp_server_serves_a_real_client(lockdown: LockdownClient, client: str) -> None:
    node = shutil.which("node")
    if node is None or not (CLIENTS / "node_modules").is_dir():
        pytest.skip(f"needs node and `npm install` in {CLIENTS}")
    async with cdp_server_with_safari_page(lockdown) as (port, _):
        process = await asyncio.create_subprocess_exec(
            node,
            str(CLIENTS / f"{client}.mjs"),
            str(port),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), CLIENT_TIMEOUT)
        finally:
            if process.returncode is None:
                process.kill()
        assert process.returncode == 0, output.decode()
