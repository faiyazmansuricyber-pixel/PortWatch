"""Strictly opt-in checks for a small set of common device defaults."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import ssl
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

DEFAULT_CREDENTIALS = Path(__file__).with_name("default_credentials.json")
MAX_ATTEMPTS_PER_HOST = 5
ATTEMPT_INTERVAL_SECONDS = 1.0


def load_default_credentials(path: str | Path = DEFAULT_CREDENTIALS) -> list[dict[str, str]]:
    """Load the small bundled manufacturer-default catalog."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    credentials = data.get("credentials", [])
    if not isinstance(credentials, list) or not all(
        isinstance(item, dict) and {"manufacturer", "username", "password"} <= item.keys()
        for item in credentials
    ):
        raise ValueError("Default credential catalog has an invalid schema.")
    if len(credentials) > 20:
        raise ValueError("Default credential catalog must remain a small curated list of at most 20 entries.")
    return credentials


def run_default_credential_tests(
    hosts: list[dict[str, Any]],
    log_path: str | Path,
    *,
    permission_confirmed: bool,
    attempt_fn: Callable[[str, int, dict[str, Any], str, str, float], bool] | None = None,
    timeout: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Path:
    """Test at most five defaults per host and append one masked record per try."""
    if not permission_confirmed:
        raise PermissionError("--try-default-creds requires --i-have-permission for every target.")
    selected_credentials = load_default_credentials()[:MAX_ATTEMPTS_PER_HOST]
    transport = attempt_fn or _attempt_login
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as log:
        for host in hosts:
            candidate_forms = [
                (int(port["port"]), (port.get("login_page") or {}).get("login_form"))
                for port in host.get("ports", [])
                if port.get("state") == "open"
            ]
            forms = [(port, form) for port, form in candidate_forms if form and form.get("method", "").upper() == "POST" and form.get("same_origin") is True]
            if not forms or not selected_credentials:
                continue
            attempt_count = 0
            successful = False
            previous_attempt: float | None = None
            for port, form in forms:
                for credential in selected_credentials:
                    if attempt_count >= MAX_ATTEMPTS_PER_HOST or successful:
                        break
                    now = clock()
                    if previous_attempt is not None:
                        remaining = ATTEMPT_INTERVAL_SECONDS - (now - previous_attempt)
                        if remaining > 0:
                            sleep(remaining)
                    username = str(credential["username"])
                    password = str(credential["password"])
                    try:
                        successful = bool(transport(host["ip"], port, form, username, password, timeout))
                        outcome = "success" if successful else "failure"
                    except Exception:
                        successful = False
                        outcome = "failure"
                    previous_attempt = clock()
                    attempt_count += 1
                    entry = {
                        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                        "target": host["ip"],
                        "port": port,
                        "attempt": attempt_count,
                        "manufacturer": credential["manufacturer"],
                        "username_masked": "********",
                        "password_masked": "********",
                        "result": outcome,
                    }
                    log.write(json.dumps(entry, separators=(",", ":")) + "\n")
                    log.flush()
                if attempt_count >= MAX_ATTEMPTS_PER_HOST or successful:
                    break
            host["default_credential_test"] = {
                "result": "success" if successful else "failure",
                "attempts": attempt_count,
            }
    return path


def _attempt_login(host: str, port: int, form: dict[str, Any], username: str, password: str, timeout: float) -> bool:
    """Submit one detected same-origin form and retain no response credentials."""
    action = urlsplit(str(form.get("action", "")))
    if action.scheme not in {"http", "https"} or not action.hostname or not form.get("same_origin"):
        return False
    secure = action.scheme == "https"
    connection: http.client.HTTPConnection
    if secure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    path = action.path or "/"
    if action.query:
        path += f"?{action.query}"
    body = urlencode({str(form["username_field"]): username, str(form["password_field"]): password})
    try:
        connection.request("POST", path, body=body, headers={
            "Host": host,
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body.encode("ascii"))),
            "Connection": "close",
            "User-Agent": "PortWatch/2.3",
        })
        response = connection.getresponse()
        response_body = response.read(8192).decode("utf-8", errors="replace").casefold()
        location = (response.getheader("Location") or "").casefold()
        if response.status in {301, 302, 303, 307, 308} and location and not any(word in location for word in ("login", "signin", "error")):
            return True
        return any(marker in response_body for marker in ("logout", "sign out", "logged in", "welcome")) and 'type="password"' not in response_body
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return False
    finally:
        connection.close()