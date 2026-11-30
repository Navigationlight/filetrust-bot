"""Підрахунок підсумкового балу ризику та визначення вердикту."""

from filetrust.models import Finding


def score(findings: list[Finding]) -> tuple[int, str]:
    """Сумує бали знахідок зі стелею 100 та повертає оцінку з текстовим вердиктом."""
    total = min(100, sum(f.points for f in findings))
    if total >= 60:
        return total, "🔴 ВИСОКИЙ РИЗИК"
    if total >= 30:
        return total, "🟡 ПІДОЗРІЛО"
    return total, "🟢 НИЗЬКИЙ РИЗИК"
