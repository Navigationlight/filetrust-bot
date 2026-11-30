"""Оцінка точності та швидкості аналізатора на реальних папках з файлами."""

import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from filetrust.pipeline import analyze        # noqa: E402
from filetrust.scoring.explain import assess  # noqa: E402

THRESHOLDS = (20, 30, 40, 60)


def scan(folder: str, max_mb: int) -> list[tuple[Path, int | None, list[str], float]]:
    """Сканує всі файли в папці та повертає оцінку ризику, правила й час обробки."""
    rows = []
    for path in sorted(Path(folder).rglob("*")):
        if not path.is_file() or path.stat().st_size > max_mb * 1024 * 1024:
            continue
        t0 = time.perf_counter()
        try:
            _, findings = analyze(path, path.name)
        except Exception as exc:
            rows.append((path, None, [f"CRASH:{type(exc).__name__}"], 0.0))
            continue
        assessment = assess(findings)
        rows.append((path, assessment.total, [f.id for f in assessment.findings], time.perf_counter() - t0))
    return rows


def main() -> None:
    """Запускає перевірку на чистих та/або шкідливих папках і друкує звіт."""
    ap = argparse.ArgumentParser()
    ap.add_argument("clean_pos", nargs="?")
    ap.add_argument("bad_pos", nargs="?")
    ap.add_argument("--clean")
    ap.add_argument("--bad")
    ap.add_argument("--max-mb", type=int, default=20)
    ap.add_argument("--errors", type=int, default=15)
    args = ap.parse_args()

    clean_dir = args.clean or args.clean_pos
    bad_dir = args.bad or args.bad_pos
    if not clean_dir and not bad_dir:
        ap.error("вкажіть хоча б одну папку через --clean або --bad")

    clean_raw = scan(clean_dir, args.max_mb) if clean_dir else []
    bad_raw = scan(bad_dir, args.max_mb) if bad_dir else []

    crashes = [r for r in clean_raw + bad_raw if r[1] is None]
    clean = [r for r in clean_raw if r[1] is not None]
    bad = [r for r in bad_raw if r[1] is not None]

    print(f"clean={len(clean)}  bad={len(bad)}  падінь={len(crashes)}")
    if clean and bad:
        print(f"{'поріг':>5} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'точність':>9} {'повнота':>8}")
        for th in THRESHOLDS:
            tp = sum(r[1] >= th for r in bad)
            fn = len(bad) - tp
            fp = sum(r[1] >= th for r in clean)
            tn = len(clean) - fp
            prec = tp / (tp + fp) if tp + fp else float("nan")
            rec = tp / len(bad) if bad else float("nan")
            print(f"{th:>5} {tp:>4} {fp:>4} {fn:>4} {tn:>4} {prec:>9.1%} {rec:>8.1%}")

    th = 30
    if clean:
        fp_rows = [r for r in clean if r[1] >= th]
        print(f"\nХибні спрацювання (>= {th}): {len(fp_rows)} з {len(clean)}")
        for path, score_val, ids, _ in fp_rows[:args.errors]:
            print(f"  {score_val:>3} {path.name}  {','.join(ids)}")

    if bad:
        fn_rows = [r for r in bad if r[1] < th]
        print(f"\nПропущені (< {th}): {len(fn_rows)} з {len(bad)}")
        for path, score_val, ids, _ in fn_rows[:args.errors]:
            print(f"  {score_val:>3} {path.name}  {','.join(ids) or '-'}")

    for title, rows in (("clean", clean), ("bad", bad)):
        if rows:
            counts = Counter(rule_id for r in rows for rule_id in set(r[2]))
            print(f"Правила на {title}: {dict(counts.most_common(12))}")

    slow = [(path.name, round(dt, 1)) for path, _, _, dt in clean + bad if dt > 2]
    if slow:
        print("Повільні (>2 с):", slow)
    for path, _, ids, _ in crashes:
        print("ПАДІННЯ:", path, ids)


if __name__ == "__main__":
    main()
