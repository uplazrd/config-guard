"""Построчное сравнение версий файлов."""

from __future__ import annotations

import difflib


def _decode_lines(data: bytes | None) -> list[str] | None:
    if data is None:
        return []
    if b"\x00" in data:
        return None
    # unified_diff ждёт строки с переводом строки, иначе соседние строки склеиваются.
    return [line + "\n" for line in data.decode("utf-8", errors="replace").splitlines()]


def line_diff(path: str, baseline: bytes | None, current: bytes | None) -> str:
    """Вернуть unified diff между эталоном и текущим состоянием.

    ``None`` означает отсутствие файла. Для двоичных данных построчный
    diff невозможен; выводится поясняющая строка.
    """
    if baseline == current:
        return ""
    old_label = f"эталон/{path}" if baseline is not None else "/dev/null"
    new_label = f"текущий/{path}" if current is not None else "/dev/null"
    old_lines = _decode_lines(baseline)
    new_lines = _decode_lines(current)
    if old_lines is None or new_lines is None:
        return "Двоичные данные: построчный diff недоступен.\n"
    diff = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=old_label,
            tofile=new_label,
            lineterm="\n",
        )
    )
    if not diff:
        return "Файл не содержит строк (пустой файл).\n"
    return diff
