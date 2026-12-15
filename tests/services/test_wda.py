from typing import Any, Optional, cast

from pymobiledevice3.services.wda import WdaServiceClient


async def test_press_button_uses_the_cached_session(monkeypatch) -> None:
    """start_session() caches its id for later calls; press_button must use it like find_element/click."""
    requests: list[str] = []

    async def request_json(self, method: str, path: str, payload: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        requests.append(path)
        return {}

    monkeypatch.setattr(WdaServiceClient, "_request_json", request_json)
    client = WdaServiceClient(service_provider=cast(Any, None))
    client.session_id = "S1"

    await client.press_button("volumeUp")

    assert requests == ["/session/S1/wda/pressButton"]
