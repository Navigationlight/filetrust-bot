"""Ізольований процес для статичного аналізу одного файлу."""

import json
import sys
import traceback
from dataclasses import asdict
from pathlib import Path

MEMORY_LIMIT = 2 * 1024 ** 3   # 2 ГБ адресного простору
CPU_LIMIT_SEC = 50


def _limits() -> None:
    """Обмежує оперативну пам'ять і процесорний час на Linux."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
        resource.setrlimit(resource.RLIMIT_CPU, (CPU_LIMIT_SEC, CPU_LIMIT_SEC))
    except Exception:
        # На Windows модуля resource немає, спрацьовує зовнішній таймаут.
        pass


def main() -> None:
    """Читає шлях до файлу зі stdin, виконує аналіз і повертає результат у JSON."""
    _limits()
    req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    try:
        from filetrust.pipeline import analyze
        info, findings = analyze(Path(req["path"]), req["name"])
        out = {
            "info": {**asdict(info), "path": str(info.path)},
            "findings": [asdict(f) for f in findings],
        }
    except BaseException as exc:
        traceback.print_exc(file=sys.stderr)
        out = {"error": type(exc).__name__}
    sys.stdout.write(json.dumps(out, ensure_ascii=True))


if __name__ == "__main__":
    main()
