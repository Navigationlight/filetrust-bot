"""Профіль analyze() на «<form » * 200000. Запуск з кореня проєкту: python diag2.py"""
import cProfile
import pstats
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "src")
from filetrust.pipeline import analyze

p = Path(tempfile.mkdtemp()) / "s.bin"
p.write_bytes(b"<html>" + b"<form " * 200_000)
pr = cProfile.Profile()
pr.enable()
analyze(p, "a.html")
pr.disable()
pstats.Stats(pr).sort_stats("cumulative").print_stats(12)