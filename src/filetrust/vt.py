"""Необов'язкова перевірка контрольної суми SHA-256 через API VirusTotal."""

import asyncio
import logging

import aiohttp

log = logging.getLogger(__name__)
URL = "https://www.virustotal.com/api/v3/files/{}"


def parse(payload: dict) -> dict | None:
    """Витягує зі статистики VirusTotal кількість спрацювань антивірусних рушіїв."""
    try:
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        total = sum(int(v) for v in stats.values())
        mal = int(stats.get("malicious", 0))
        sus = int(stats.get("suspicious", 0))
        return {"malicious": mal, "suspicious": sus, "bad": mal + sus, "total": total}
    except (KeyError, TypeError, ValueError):
        return None


async def lookup(sha256: str, key: str, timeout: float = 6.0) -> dict | None:
    """Шукає хеш у VirusTotal. Повертає None без ключа або при збої мережі."""
    if not key:
        return None
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.get(URL.format(sha256), headers={"x-apikey": key}) as resp:
                if resp.status == 404:
                    return {"unknown": True}
                if resp.status != 200:
                    log.warning("VirusTotal відповів %s", resp.status)
                    return None
                return parse(await resp.json())
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
        log.warning("VirusTotal недоступний: %s", exc)
        return None
