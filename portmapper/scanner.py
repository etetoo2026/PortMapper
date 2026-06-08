import asyncio
import ipaddress
from dataclasses import dataclass
from typing import AsyncIterator


BANNERS: dict[int, bytes] = {
    80:   b"GET / HTTP/1.0\r\n\r\n",
    443:  b"GET / HTTP/1.0\r\n\r\n",
    21:   b"",
    22:   b"",
    25:   b"EHLO test\r\n",
    3306: b"\x00",
    6379: b"PING\r\n",
}

WELL_KNOWN = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,27017]


@dataclass
class PortResult:
    port: int
    open: bool
    banner: str = ""


async def probe(host: str, port: int, timeout: float = 1.5) -> PortResult:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        banner_bytes = b""
        probe_data = BANNERS.get(port)
        if probe_data is not None:
            if probe_data:
                writer.write(probe_data)
                await writer.drain()
            try:
                banner_bytes = await asyncio.wait_for(reader.read(256), timeout=1.0)
            except asyncio.TimeoutError:
                pass
        writer.close()
        await writer.wait_closed()
        return PortResult(port=port, open=True, banner=banner_bytes.decode(errors="replace").strip()[:80])
    except (ConnectionRefusedError, asyncio.TimeoutError, OSError):
        return PortResult(port=port, open=False)


async def scan(host: str, ports: list[int], rate: int = 500) -> AsyncIterator[PortResult]:
    sem = asyncio.Semaphore(rate)

    async def guarded(p: int) -> PortResult:
        async with sem:
            return await probe(host, p)

    tasks = [asyncio.create_task(guarded(p)) for p in ports]
    for coro in asyncio.as_completed(tasks):
        result = await coro
        if result.open:
            yield result


def expand_ports(spec: str | None, top: int | None) -> list[int]:
    if top:
        return sorted(WELL_KNOWN)[:top]
    if not spec:
        return WELL_KNOWN
    ports = set()
    for part in spec.split(","):
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)
