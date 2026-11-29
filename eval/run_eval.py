import argparse
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from filetrust.pipeline import analyze        # noqa: E402
from filetrust.scoring.engine import score    # noqa: E402

THRESHOLDS = (20, 30, 40, 60)


def scan(folder, max_mb):
    rows = []
    for p in sorted(Path(folder).rglob("*")):
        if not p.is_file() or p.stat().st_size > max_mb * 1024 * 1024:
            continue
        t = time.perf_counter()
        try:
            _, fs = analyze(p, p.name)
        except Exception as e:
            rows.append((p, None, [f"CRASH:{type(e).__name__}"], 0))
            continue
        rows.append((p, score(fs)[0], [f.id for f in fs], time.perf_counter() - t))
    return rows


def _pct(x):
    # якщо ділити нема на що, пишемо н/д
    return "н/д" if x != x else f"{x:.1%}"


def write_md(path, n_clean, n_bad, n_crash, table, clean, bad):
    # таблиця для README і слайдів
    th = 30
    lines = ["# Результати на реальних файлах", "",
             f"Чистих файлів {n_clean}, файлів із небезпечними ознаками {n_bad}, падінь {n_crash}.", "",
             "| Поріг | Знайдено | Хибні | Пропущено | Точність | Повнота |", "|---|---|---|---|---|---|"]
    for t, tp, fp, fn, tn, prec, rec in table:
        lines.append(f"| {t} | {tp} | {fp} | {fn} | {_pct(prec)} | {_pct(rec)} |")
    lines += ["", f"## Хибні спрацювання на порозі {th}", ""]
    lines += [f"- {p.name} бали {s} правила {', '.join(i)}" for p, s, i, _ in clean if s >= th][:30] or ["Немає."]
    lines += ["", f"## Пропущені на порозі {th}", ""]
    lines += [f"- {p.name} бали {s}" for p, s, i, _ in bad if s < th][:30] or ["Немає."]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("clean_pos", nargs="?")
    ap.add_argument("bad_pos", nargs="?")
    ap.add_argument("--clean"); ap.add_argument("--bad")
    ap.add_argument("--max-mb", type=int, default=20)
    ap.add_argument("--errors", type=int, default=15)
    ap.add_argument("--md", help="записати результат у файл markdown для README")
    a = ap.parse_args()
    clean_dir, bad_dir = a.clean or a.clean_pos, a.bad or a.bad_pos
    clean = scan(clean_dir, a.max_mb) if clean_dir else []
    bad = scan(bad_dir, a.max_mb) if bad_dir else []
    crashes = [r for r in clean + bad if r[1] is None]
    clean = [r for r in clean if r[1] is not None]
    bad = [r for r in bad if r[1] is not None]

    print(f"clean={len(clean)}  bad={len(bad)}  падінь={len(crashes)}")
    table = []
    print(f"{'поріг':>5} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'точність':>9} {'повнота':>8}")
    for th in THRESHOLDS:
        tp = sum(r[1] >= th for r in bad); fn = len(bad) - tp
        fp = sum(r[1] >= th for r in clean); tn = len(clean) - fp
        prec = tp / (tp + fp) if tp + fp else float("nan")
        rec = tp / len(bad) if bad else float("nan")
        print(f"{th:>5} {tp:>4} {fp:>4} {fn:>4} {tn:>4} {prec:>9.1%} {rec:>8.1%}")
        table.append((th, tp, fp, fn, tn, prec, rec))
    th = 30
    print(f"\nХибні спрацювання (>= {th}):")
    for p, s, ids, _ in [r for r in clean if r[1] >= th][:a.errors]:
        print(f"  {s:>3} {p.name}  {','.join(ids)}")
    print(f"Пропущені (< {th}):")
    for p, s, ids, _ in [r for r in bad if r[1] < th][:a.errors]:
        print(f"  {s:>3} {p.name}  {','.join(ids) or '-'}")
    for title, rows in (("clean", clean), ("bad", bad)):
        c = Counter(i for r in rows for i in set(r[2]))
        print(f"Правила на {title}: {dict(c.most_common(12))}")
    slow = [(p.name, round(t, 1)) for p, _, _, t in clean + bad if t > 2]
    if slow: print("Повільні (>2 c):", slow)
    for p, _, ids, _ in crashes: print("ПАДІННЯ:", p, ids)
    if a.md:
        write_md(a.md, len(clean), len(bad), len(crashes), table, clean, bad)


if __name__ == "__main__":
    main()
