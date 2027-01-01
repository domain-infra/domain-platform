"""Render HTTPS routes inside an authorized Ingress installation."""

from domain_delegation.schema import check

from domain_network.ingress.authority import Reservation
from domain_network.ingress.policy import Assignment, Service


def approved(entry: Assignment, item: Reservation) -> Service:
    service = entry.service
    check(entry.permits(item.request) and item.effect.consumer == entry.consumer)
    return service


def approvals(entry: Assignment, item: Reservation) -> bytes:
    service = approved(entry, item)
    check(item.effect.purpose == "binding" and item.effect.deadline is None)
    check(entry.placement.role == "approvals")
    # Both browser sessions terminate only at the verified, dedicated Approvals origin.
    settings = """proxy_set_header Connection close;
        proxy_set_header Cookie $http_cookie;
        proxy_cache off;
        proxy_buffering off;
        proxy_request_buffering off;
        client_max_body_size 16k;"""
    return _server(
        service,
        str(entry.placement.listener),
        "portal",
        settings,
        controls="""access_log off;
    error_log /dev/null crit;""",
    )


def stream(entry: Assignment, item: Reservation, *, now: int) -> bytes:
    service = approved(entry, item)
    check(item.effect.purpose == "lease" and item.effect.deadline is not None)
    check(
        item.effect.deadline is not None
        and now < item.effect.deadline <= now + service.max_seconds
    )
    check(entry.placement.role == "stream")
    settings = """proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Connection $stream_connection;
        proxy_set_header Upgrade $stream_upgrade;
        proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;
        proxy_set_header Sec-WebSocket-Version $http_sec_websocket_version;
        client_max_body_size 32m;
        proxy_request_buffering off;
        proxy_buffering off;"""
    return b"""map $http_upgrade $stream_upgrade { default ""; websocket websocket; }
map $stream_upgrade $stream_connection { default close; websocket upgrade; }
""" + _server(service, str(entry.placement.listener), "stream", settings)


def notifications(entry: Assignment, item: Reservation) -> bytes:
    """Expose stock phone checks and finite private reads. Keep administration local."""
    service = approved(entry, item)
    check(entry.placement.role == "notifications")
    check(item.effect.purpose == "binding" and item.effect.deadline is None)
    settings = """if ($request_method != GET) { return 405; }
        if ($request_uri !~ "^/d[0-9a-f]{32}/(auth|json[?]poll=1&(since|id)=[A-Za-z0-9_-]{1,64})$") { return 404; }
        if ($http_upgrade != "") { return 403; }
        if ($http_transfer_encoding != "") { return 400; }
        if ($content_length !~ "^(0|)$") { return 400; }
        proxy_bind 127.0.0.1;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Connection close;
        proxy_set_header Authorization $http_authorization;
        proxy_cache off;
        proxy_buffering off;
        proxy_hide_header Cache-Control;
        add_header Cache-Control "private, no-store" always;"""
    return _server(
        service,
        str(entry.placement.listener),
        "notifications",
        settings,
        controls="""access_log off;
    error_log /dev/null crit;
    keepalive_timeout 0;
    keepalive_requests 1;""",
        pass_origin=False,
    )


def _server(
    service: Service,
    listener: str,
    leaf: str,
    settings: str,
    *,
    controls: str = "",
    pass_origin: bool = True,
) -> bytes:
    authority = service.name if service.port == 443 else f"{service.name}:{service.port}"
    extra = f"\n    {controls}" if controls else ""
    fields = (
        """proxy_set_header Origin $http_origin;
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Content-Encoding $http_content_encoding;
        """
        if pass_origin
        else ""
    )
    return f"""server {{
    listen {listener}:{service.port} ssl;
    server_name {service.name};{extra}
    ssl_certificate {leaf}.pem;
    ssl_certificate_key {leaf}.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    if ($ssl_server_name != "{service.name}") {{ return 421; }}
    if ($http_host != "{authority}") {{ return 421; }}
    location / {{
        proxy_pass https://{service.address}:{service.upstream_port};
        proxy_ssl_server_name on;
        proxy_ssl_name {service.identity};
        proxy_ssl_trusted_certificate origin.pem;
        proxy_ssl_verify on;
        proxy_ssl_session_reuse off;
        proxy_http_version 1.1;
        proxy_pass_request_headers off;
        proxy_set_header Host $http_host;
        {fields}{settings}
        proxy_next_upstream off;
        proxy_redirect off;
        proxy_connect_timeout 3s;
        proxy_read_timeout 10s;
    }}
}}
""".encode("ascii")
