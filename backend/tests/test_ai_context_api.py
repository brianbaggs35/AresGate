"""The owner's notes about their network, from the web app."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.ai import network_context, service
from app.audit import Action
from app.models import User, utcnow
from tests.test_ai_api import audited

BASE = "/api/ai/network-context"


def headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def change(client: TestClient, token: str, text: str):
    return client.put(BASE, json={"text": text}, headers=headers(token))


def preview(client: TestClient, token: str, text: str):
    return client.post(f"{BASE}/preview", json={"text": text}, headers=headers(token))


def chosen(session: Session, provider: str | None, redaction: str) -> None:
    row = service.usage(session, utcnow())
    row.provider = provider
    row.redaction = redaction
    session.commit()


def test_it_is_empty_until_written(client: TestClient, csrf_token: str) -> None:
    assert client.get(BASE).json() == {
        "text": "",
        "max_length": network_context.MAX_LENGTH,
        "updated_at": None,
    }


def test_what_is_written_is_kept_and_recorded_without_the_words(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    saved = change(client, csrf_token, "  The secret garage.\r\nSecond line. ")

    assert saved.status_code == 200
    assert saved.json()["text"] == "The secret garage.\nSecond line."
    assert saved.json()["updated_at"] is not None
    assert client.get(BASE).json() == saved.json()
    change(client, csrf_token, "The secret garage.\nSecond line.")
    [event] = audited(session, Action.AI_CONTEXT_CHANGED)
    assert "garage" not in str(event.detail)


def test_clearing_it(client: TestClient, csrf_token: str) -> None:
    change(client, csrf_token, "x")

    assert change(client, csrf_token, "").json()["text"] == ""


def test_too_much_is_refused(client: TestClient, csrf_token: str) -> None:
    limit = network_context.MAX_LENGTH

    assert change(client, csrf_token, "x" * limit).status_code == 200
    refused = change(client, csrf_token, "x" * (limit + 1))
    assert refused.status_code == 422
    assert str(limit) in refused.json()["detail"][0]["msg"]
    assert change(client, csrf_token, "x" * (limit * 2 + 1)).status_code == 422
    assert preview(client, csrf_token, "x" * (limit + 1)).status_code == 422


def test_the_preview_hides_the_home_and_keeps_nothing(client: TestClient, csrf_token: str) -> None:
    said = preview(client, csrf_token, "The NAS is 192.168.1.10.").json()

    assert said["level"] == "balanced"
    assert said["provider"] is None
    assert "192.168.1.10" not in said["text"]
    assert "HOST_" in said["text"]
    assert client.get(BASE).json()["text"] == ""
    assert preview(client, csrf_token, " ").json()["text"] == ""


def test_the_preview_follows_the_level_without_a_provider(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    chosen(session, None, "strict")
    assert preview(client, csrf_token, "203.0.113.9").json()["level"] == "strict"

    # Local is only for a provider at home, and there is none chosen.
    chosen(session, None, "local")
    assert preview(client, csrf_token, "192.168.1.10").json()["level"] == "balanced"


def test_the_preview_is_for_the_chosen_provider(
    client: TestClient, csrf_token: str, session: Session, account: User
) -> None:
    client.put(
        "/api/ai/providers/ollama",
        json={"model": "", "base_url": "http://192.168.1.50:11434"},
        headers=headers(csrf_token),
    )
    chosen(session, "ollama", "local")

    said = preview(client, csrf_token, "The NAS is 192.168.1.10.").json()

    assert said["level"] == "local"
    assert said["text"] == "The NAS is 192.168.1.10."
    assert said["provider"]


def test_it_is_only_for_someone_signed_in(client: TestClient, account: User) -> None:
    answers = [
        client.get(BASE),
        client.put(BASE, json={"text": "x"}),
        client.post(f"{BASE}/preview", json={"text": "x"}),
    ]

    assert [answer.status_code for answer in answers] == [401, 401, 401]
