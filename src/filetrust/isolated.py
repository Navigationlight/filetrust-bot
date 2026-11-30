"""Запуск аналізу файлу в ізольованому дочірньому процесі без доступу до секретів."""

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from filetrust.config import INTEL_DIR, TIMEOUT_SEC
from filetrust.models import FileInfo, Finding

log = logging.getLogger("filetrust")
SRC_DIR = str(Path(__file__).resolve().parents[1])

# Дочірній процес отримує лише системні змінні без токенів бота та ключів API.
_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR")


class AnalysisError(Exception):
    """Помилка виконання або таймаут ізольованого аналізу файлу."""


def _worker_env() -> dict[str, str]:
    """Формує мінімальне середовище для процесу filetrust.worker."""
    env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    env["PYTHONPATH"] = SRC_DIR
    env["INTEL_DIR"] = INTEL_DIR
    return env


async def analyze_isolated(
    path: Path,
    name: str,
    timeout: float = TIMEOUT_SEC,
) -> tuple[FileInfo, list[Finding]]:
    """Виконує аналіз файлу в окремому процесі та повертає FileInfo і список знахідок."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "filetrust.worker",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_worker_env(),
    )
    payload = json.dumps({"path": str(path), "name": name}).encode("utf-8")

    try:
        out, err = await asyncio.wait_for(proc.communicate(payload), timeout)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    if err:
        log.warning("worker stderr: %s", err.decode("utf-8", "replace")[-800:])
    if proc.returncode != 0:
        raise AnalysisError(f"worker exit code {proc.returncode}")

    try:
        data = json.loads(out)
    except ValueError as exc:
        raise AnalysisError("worker returned invalid output") from exc

    if "error" in data:
        raise AnalysisError(data["error"])

    raw_info = data["info"]
    info = FileInfo(
        name=raw_info["name"],
        path=Path(raw_info["path"]),
        size=raw_info["size"],
        sha256=raw_info["sha256"],
        mime=raw_info["mime"],
        kind=raw_info["kind"],
        meta=raw_info.get("meta") or {},
    )
    return info, [Finding(**item) for item in data["findings"]]
