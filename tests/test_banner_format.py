"""HTTP response banners are summarized for compact, readable output."""

from portwatch.banner import format_http_banner


def test_http_banner_shows_status_server_and_location_only() -> None:
    response = b"HTTP/1.1 302 Found\r\nServer: RouterOS/7.1\r\nLocation: https://router.local/login\r\nContent-Length: 0\r\n\r\n"
    assert format_http_banner(response) == "HTTP 302 | Server: RouterOS/7.1 | Location: https://router.local/login"