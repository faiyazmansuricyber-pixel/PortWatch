"""Low-impact HTTP security-header, disclosure, and HTTPS redirect checks."""

from __future__ import annotations

import http.client
from html.parser import HTMLParser
import re
import ssl
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9090}
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options")


def inspect_http(host: str, port: int, timeout: float = 1.0) -> dict[str, Any]:
    """Issue one HEAD request and return observable HTTP hardening details."""
    if port not in WEB_PORTS:
        return {}
    secure = port in {443, 8443}
    connection: http.client.HTTPConnection
    if secure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("HEAD", "/", headers={"Host": host, "Connection": "close", "User-Agent": "PortWatch/2.0"})
        response = connection.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        missing = [header for header in SECURITY_HEADERS if header not in headers and (header != "strict-transport-security" or secure)]
        redirects_https = response.status in {301, 302, 307, 308} and headers.get("location", "").lower().startswith("https://")
        return {
            "status": response.status,
            "missing_security_headers": missing,
            "server_header": server,
            "powered_by_header": powered_by,
            "server_version_leakage": bool(server and any(character.isdigit() for character in server) or powered_by),
            "redirects_to_https": redirects_https,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return {"error": "HTTP check did not receive a valid response."}
    finally:
        connection.close()


class _LoginPageParser(HTMLParser):
    """Extract only visible page labels and form field names from bounded HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self.current_form: dict[str, Any] | None = None
        self.title_parts: list[str] = []
        self.visible_parts: list[str] = []
        self.in_title = False
        self.hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.casefold(): value or "" for name, value in attrs}
        if tag.casefold() == "script" or tag.casefold() == "style":
            self.hidden_depth += 1
        if tag.casefold() == "title":
            self.in_title = True
        if tag.casefold() == "form":
            self.current_form = {
                "method": values.get("method", "get").upper(),
                "action": values.get("action", ""),
                "fields": [],
            }
            self.forms.append(self.current_form)
        if tag.casefold() == "input" and self.current_form is not None:
            field_type = values.get("type", "text").casefold()
            self.current_form["fields"].append({"type": field_type, "name": values.get("name") or values.get("id", "")})

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.casefold()
        if lowered in {"script", "style"} and self.hidden_depth:
            self.hidden_depth -= 1
        if lowered == "title":
            self.in_title = False
        if lowered == "form":
            self.current_form = None

    def handle_data(self, data: str) -> None:
        text = " ".join(data.split())
        if not text:
            return
        if self.in_title:
            self.title_parts.append(text)
        if not self.hidden_depth:
            self.visible_parts.append(text)


def parse_login_page(body: str, page_url: str) -> dict[str, Any] | None:
    """Return evidence for a form with password and username/text fields."""
    parser = _LoginPageParser()
    parser.feed(body[:65536])
    title = " ".join(parser.title_parts)[:160]
    visible_text = " ".join(parser.visible_parts)[:2000]
    brand_match = re.search(r"\b(?:brand|model|product|firmware|device)\s*[:#-]\s*([^|.;]{2,100})", visible_text, re.I)
    brand_model = " ".join(brand_match.group(1).split())[:100] if brand_match else ""
    for form in parser.forms:
        fields = form["fields"]
        password = next((field for field in fields if field["type"] == "password" and field["name"]), None)
        username = next((field for field in fields if field["type"] in {"text", "username", "email"} and field["name"]), None)
        if password and username:
            action = urljoin(page_url, form["action"] or page_url)
            page_parts = urlsplit(page_url)
            action_parts = urlsplit(action)
            return {
                "title": title,
                "brand_model": brand_model,
                "visible_text": visible_text[:240],
                "login_form": {
                    "method": form["method"],
                    "action": action,
                    "same_origin": _url_origin(action_parts) == _url_origin(page_parts),
                    "username_field": username["name"],
                    "password_field": password["name"],
                },
            }
    return None


def inspect_login_page(
    host: str,
    port: int,
    timeout: float = 1.0,
    limiter: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Fetch bounded HTML from an open web port, following only same-origin redirects."""
    if port not in WEB_PORTS:
        return {}
    secure = port in {443, 8443}
    scheme = "https" if secure else "http"
    url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    current_url = f"{scheme}://{url_host}:{port}/"
    initial_origin = _url_origin(urlsplit(current_url))
    for _redirect_count in range(4):
        parts = urlsplit(current_url)
        path = parts.path or "/"
        if parts.query:
            path += f"?{parts.query}"
        connection: http.client.HTTPConnection
        if secure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            connection = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            if limiter:
                limiter()
            connection.request("GET", path, headers={"Host": parts.netloc, "Connection": "close", "User-Agent": "PortWatch/2.3"})
            response = connection.getresponse()
            location = response.getheader("Location", "")
            raw_body = response.read(65536)
            if response.status in {301, 302, 303, 307, 308} and location:
                redirected_url = urljoin(current_url, location)
                if _url_origin(urlsplit(redirected_url)) != initial_origin or redirected_url == current_url:
                    return {}
                current_url = redirected_url
                continue
            content_type = response.getheader("Content-Type", "")
            if content_type and "html" not in content_type.casefold() and not raw_body.lstrip().startswith(b"<"):
                return {}
            body = raw_body.decode("utf-8", errors="replace")
            page = parse_login_page(body, current_url)
            return {"scheme": scheme, **page} if page else {}
        except (OSError, http.client.HTTPException, ssl.SSLError, UnicodeError):
            return {}
        finally:
            connection.close()
    return {}


def _url_origin(parts: Any) -> tuple[str, str, int | None] | None:
    try:
        scheme = parts.scheme.casefold()
        host = (parts.hostname or "").casefold()
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, host, port