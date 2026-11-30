"""Built-in service bundles: what a service really needs to work.

Domains match the domain itself and every subdomain (dnsmasq semantics),
so "googlevideo.com" covers "rr3---sn-abc.googlevideo.com".
Edit or extend this list as you learn what your devices need.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    title: str
    domains: tuple[tuple[str, str], ...]  # (domain, why it's needed)
    protocol: str  # "tcp", "udp" or "both"
    ports: tuple[int, ...]


SERVICES: dict[str, Service] = {
    s.name: s
    for s in [
        Service(
            "youtube", "YouTube",
            (
                ("youtube.com", "The website and app"),
                ("googlevideo.com", "The video streams"),
                ("ytimg.com", "Thumbnails and images"),
                ("ggpht.com", "Channel pictures"),
                ("youtubei.googleapis.com", "App data and search"),
                ("youtube-nocookie.com", "Embedded videos"),
                ("accounts.google.com", "Signing in"),
                ("gstatic.com", "Shared Google page assets"),
            ),
            "tcp", (443, 80),
        ),
        Service(
            "ntp", "Time sync (NTP)",
            (("pool.ntp.org", "Public NTP pool"),),
            "udp", (123,),
        ),
        Service(
            "windows-update", "Windows Update",
            (
                ("windowsupdate.com", "Update downloads"),
                ("update.microsoft.com", "Update service"),
                ("delivery.mp.microsoft.com", "Update delivery"),
                ("download.microsoft.com", "Downloads"),
            ),
            "tcp", (443, 80),
        ),
        Service(
            "apple-updates", "Apple software updates",
            (
                ("swscan.apple.com", "Update catalog"),
                ("swcdn.apple.com", "Update downloads"),
                ("mesu.apple.com", "Device update info"),
                ("updates.cdn-apple.com", "Update downloads"),
            ),
            "tcp", (443, 80),
        ),
        Service(
            "spotify", "Spotify",
            (
                ("spotify.com", "The app and website"),
                ("scdn.co", "Audio and images"),
                ("spotifycdn.com", "Audio delivery"),
            ),
            "tcp", (443, 80, 4070),
        ),
    ]
}


def describe_services() -> str:
    lines = []
    for s in SERVICES.values():
        doms = ", ".join(d for d, _ in s.domains)
        lines.append(f"- {s.name}: {s.title} ({s.protocol} {','.join(map(str, s.ports))}; {doms})")
    return "\n".join(lines)


def domain_reason(domain: str) -> str | None:
    for s in SERVICES.values():
        for d, why in s.domains:
            if d == domain:
                return why
    return None
