#!/usr/bin/env python3
"""Compare `peaudit` with third-party PE tools on the same files.

The question is not "whose findings are better" but what each tool does with a
file whose header is deliberately broken: return a header model, refuse the
file with an error, or die. The three outcomes are recorded separately, because
a parser that refuses a file and a parser that crashes the pipeline are not the
same thing for the queue that calls it.

Every tool runs in its own process except `pefile`, which is a Python library:
an exception there is the analogue's own way of refusing a file, exactly as the
presentation claims ("аварийно падают с PEFormatError").

Usage:

    py tools/analogues/run.py --dataset corkami --out docs/experiments/<date>
    py tools/analogues/run.py --dataset system32 --out docs/experiments/<date>

Tools are located by explicit paths; a missing binary is recorded as
`unavailable` instead of failing the run, so a partial matrix is still usable.

Requires: Python 3.9+, `pip install pefile`.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

TOOLS = ("peaudit", "goblin", "pefile", "manalyze", "diec")
TIMEOUT_SECONDS = 30
JOBS = 8
# Same set as `xtask experiment`: the corpus directory also holds sources,
# readme files and test data that are not PE images.
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".cpl"}


@dataclass
class Row:
    file: str
    tool: str
    status: str
    elapsed_ms: int
    error: str
    is_64: str
    sections: str
    entry: str
    image_base: str
    filetype: str


def probe_peaudit(xtask: str, path: Path) -> Row:
    return run_json_worker(xtask, "peaudit-worker", path, "peaudit")


def probe_goblin(xtask: str, path: Path) -> Row:
    return run_json_worker(xtask, "goblin-worker", path, "goblin")


def run_json_worker(xtask: str, task: str, path: Path, tool: str) -> Row:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [xtask, task, str(path)],
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return Row(str(path), tool, "timeout", elapsed_ms(started), "", "", "", "", "", "")
    elapsed = elapsed_ms(started)

    if proc.returncode != 0:
        # The worker returns 1 for its own error path (`std::fs::read` failed);
        # everything else is the process dying: 101 is a Rust panic, an abort
        # or a signal shows up as 3 / 134 / a negative value on Unix.
        status = "refused" if proc.returncode == 1 else "crash"
        return Row(str(path), tool, status, elapsed, text(proc.stderr), "", "", "", "", "")

    try:
        view = json.loads(proc.stdout.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        return Row(str(path), tool, "refused", elapsed, f"unreadable JSON: {exc}", "", "", "", "", "")

    if tool == "peaudit":
        # `failed` means the file is not a PE image at all: a refusal, not a crash.
        status = "refused" if view.get("state") == "failed" else "ok"
    elif view.get("panic"):
        # `goblin-worker` catches the panic to keep the process alive; for the
        # comparison this is still a crash: the parser died on the input.
        status = "crash"
    else:
        status = "ok" if view.get("ok") else "refused"
    # The declared count, not the number the parser kept: the cap is a policy
    # of each tool (peaudit 4096, pefile 2048, goblin none), so comparing the
    # kept counts would measure policies instead of the header.
    sections = view.get("sections_declared")

    return Row(
        str(path),
        tool,
        status,
        elapsed,
        "" if status == "ok" else str(view.get("error") or ""),
        flag(view.get("is_64")),
        num(sections),
        num(view.get("entry")),
        num(view.get("image_base")),
        "",
    )


def probe_pefile(path: Path) -> Row:
    import warnings

    import pefile

    started = time.perf_counter()
    warnings.simplefilter("ignore")
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except BaseException as exc:  # noqa: BLE001 - the library raises many types
        return Row(str(path), "pefile", "refused", elapsed_ms(started), f"{type(exc).__name__}: {exc}", "", "", "", "", "")

    try:
        magic = pe.OPTIONAL_HEADER.Magic if hasattr(pe, "OPTIONAL_HEADER") else None
        is_64 = None if magic is None else magic == 0x20B
        entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint if hasattr(pe, "OPTIONAL_HEADER") else None
        base = pe.OPTIONAL_HEADER.ImageBase if hasattr(pe, "OPTIONAL_HEADER") else None
        return Row(
            str(path),
            "pefile",
            "ok",
            elapsed_ms(started),
            "",
            flag(is_64),
            num(pe.FILE_HEADER.NumberOfSections),
            num(entry),
            num(base),
            "PE32+" if is_64 else "PE32" if is_64 is False else "",
        )
    finally:
        pe.close()


def probe_manalyze(exe: str, path: Path) -> Row:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [exe, "-o", "json", str(path)],
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return Row(str(path), "manalyze", "timeout", elapsed_ms(started), "", "", "", "", "", "")
    elapsed = elapsed_ms(started)

    if proc.returncode != 0:
        status = "crash" if proc.returncode < 0 else "refused"
        return Row(str(path), "manalyze", status, elapsed, text(proc.stderr or proc.stdout), "", "", "", "", "")

    document = parse_json(proc.stdout)
    if document is None:
        return Row(str(path), "manalyze", "refused", elapsed, text(proc.stderr or proc.stdout), "", "", "", "", "")

    entry = next(iter(document.values()), {})
    summary = entry.get("Summary") if isinstance(entry, dict) else None
    if not isinstance(summary, dict) or not summary:
        return Row(str(path), "manalyze", "refused", elapsed, text(proc.stderr), "", "", "", "", "")

    machine = str(summary.get("Architecture") or "")
    return Row(
        str(path),
        "manalyze",
        "ok",
        elapsed,
        "",
        machine_flag(machine),
        "",
        "",
        "",
        machine,
    )


def probe_diec(exe: str, path: Path) -> Row:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [exe, "-j", str(path)],
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return Row(str(path), "diec", "timeout", elapsed_ms(started), "", "", "", "", "", "")
    elapsed = elapsed_ms(started)

    if proc.returncode != 0:
        status = "crash" if proc.returncode < 0 else "refused"
        return Row(str(path), "diec", status, elapsed, text(proc.stderr or proc.stdout), "", "", "", "", "")

    document = parse_json(proc.stdout)
    if not isinstance(document, dict) or not document.get("detects"):
        return Row(str(path), "diec", "refused", elapsed, text(proc.stderr or proc.stdout), "", "", "", "", "")

    filetype = str(document["detects"][0].get("filetype") or "")
    if not filetype or filetype.lower() == "unknown":
        return Row(str(path), "diec", "refused", elapsed, "file type not recognised", "", "", "", "", filetype)

    return Row(str(path), "diec", "ok", elapsed, "", format_flag(filetype), "", "", "", filetype)


def elapsed_ms(started: float | None = None) -> int:
    started = time.perf_counter() if started is None else started
    return int(round((time.perf_counter() - started) * 1000))


def text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").strip().replace("\n", " ")[:300]


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


def flag(value) -> str:
    if value is None:
        return ""
    return "true" if value else "false"


def num(value) -> str:
    return "" if value is None else str(value)


def machine_flag(machine: str) -> str:
    if not machine:
        return ""
    if machine in {"IMAGE_FILE_MACHINE_AMD64", "IMAGE_FILE_MACHINE_IA64", "IMAGE_FILE_MACHINE_ARM64"}:
        return "true"
    if machine in {"IMAGE_FILE_MACHINE_I386", "IMAGE_FILE_MACHINE_ARM", "IMAGE_FILE_MACHINE_THUMB"}:
        return "false"
    return ""


def format_flag(filetype: str) -> str:
    lowered = filetype.lower()
    if lowered in {"pe32+", "pe64"}:
        return "true"
    if lowered == "pe32":
        return "false"
    return ""


def collect_files(args) -> list[Path]:
    if args.dataset == "corkami":
        root = Path(args.corkami)
        if not root.is_dir():
            sys.exit(f"corkami corpus not found: {root} (run `cargo xtask corpus fetch`)")
        return sorted(
            (p for p in root.iterdir() if p.is_file() and p.suffix.lower() in PE_EXTENSIONS),
            key=lambda p: p.name.lower(),
        )

    csv_path = Path(args.system32_csv)
    if not csv_path.is_file():
        sys.exit(f"system32 listing not found: {csv_path}")
    with csv_path.open(encoding="utf-8", newline="") as handle:
        names = [row["file"] for row in csv.DictReader(handle)]
    root = Path(args.system32)
    files = [root / name for name in names]
    missing = [p for p in files if not p.is_file()]
    if missing:
        sys.exit(f"{len(missing)} files from the listing are gone, e.g. {missing[0]}")
    return files


def run(files: list[Path], args) -> list[Row]:
    tools = [tool for tool in TOOLS if tool in args.tools]
    missing = []
    if Path(args.xtask).is_file() is False:
        missing.append(f"xtask ({args.xtask})")
    if "manalyze" in tools and not Path(args.manalyze).is_file():
        missing.append(f"manalyze ({args.manalyze})")
    if "diec" in tools and not Path(args.diec).is_file():
        missing.append(f"diec ({args.diec})")

    rows: list[Row] = []
    if "pefile" in tools:
        try:
            import pefile  # noqa: F401 - availability check only
        except ImportError:
            print("unavailable: pefile (pip install pefile)", flush=True)
        else:
            print("pefile: in-process", flush=True)
            rows.extend(probe_pefile(path) for path in files)
    if missing:
        print("unavailable: " + ", ".join(missing), flush=True)

    def work(path: Path) -> list[Row]:
        produced = []
        if "peaudit" in tools and Path(args.xtask).is_file():
            produced.append(probe_peaudit(args.xtask, path))
        if "goblin" in tools and Path(args.xtask).is_file():
            produced.append(probe_goblin(args.xtask, path))
        if "manalyze" in tools and Path(args.manalyze).is_file():
            produced.append(probe_manalyze(args.manalyze, path))
        if "diec" in tools and Path(args.diec).is_file():
            produced.append(probe_diec(args.diec, path))
        return produced

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for index, produced in enumerate(pool.map(work, files), start=1):
            rows.extend(produced)
            if index % 100 == 0:
                print(f"  {index}/{len(files)}", flush=True)

    rows.sort(key=lambda row: (row.file.lower(), row.tool))
    return rows


def write_csv(path: Path, rows: list[Row]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(Row.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(asdict(row) for row in rows)


def aggregate(rows: list[Row]) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for row in rows:
        tool = stats.setdefault(
            row.tool,
            {"files": 0, "ok": 0, "refused": 0, "crash": 0, "timeout": 0, "unavailable": 0},
        )
        tool["files"] += 1
        tool[row.status] = tool.get(row.status, 0) + 1
    return stats


def agreement(rows: list[Row]) -> dict[str, dict[str, int]]:
    by_file: dict[str, dict[str, Row]] = {}
    for row in rows:
        by_file.setdefault(row.file, {})[row.tool] = row

    result: dict[str, dict[str, int]] = {
        tool: {"format": 0, "format_total": 0, "sections": 0, "sections_total": 0,
               "entry": 0, "entry_total": 0, "base": 0, "base_total": 0}
        for tool in TOOLS
    }
    for tools in by_file.values():
        ours = tools.get("peaudit")
        if ours is None or ours.status != "ok":
            continue
        for tool, row in tools.items():
            if tool == "peaudit" or row.status != "ok":
                continue
            for field, key in (
                ("is_64", "format"),
                ("sections", "sections"),
                ("entry", "entry"),
                ("image_base", "base"),
            ):
                mine, theirs = getattr(ours, field), getattr(row, field)
                if mine == "" or theirs == "":
                    continue
                result[tool][f"{key}_total"] += 1
                if mine == theirs:
                    result[tool][key] += 1
    return result


def write_markdown(path: Path, dataset: str, files: int, rows: list[Row], args) -> None:
    stats = aggregate(rows)
    agree = agreement(rows)
    lines = [
        f"# Аналоги на корпусе `{dataset}`",
        "",
        f"Файлов в выборке: {files}. Запуск: `py tools/analogues/run.py --dataset {dataset}`.",
        "",
        "## Что инструмент делает с файлом",
        "",
        "| инструмент | файлов | разобрал | отказал | упал | таймаут | недоступен |",
        "|---|---|---|---|---|---|---|",
    ]
    for tool in TOOLS:
        if tool not in stats:
            continue
        s = stats[tool]
        lines.append(
            f"| `{tool}` | {s['files']} | {s['ok']} | {s['refused']} | {s['crash']} | {s['timeout']} | {s['unavailable']} |"
        )

    lines += [
        "",
        "## Согласие с `peaudit` на общих значениях",
        "",
        "| инструмент | формат | секции | entry point | image base |",
        "|---|---|---|---|---|",
    ]
    for tool in TOOLS:
        if tool not in agree:
            continue
        a = agree[tool]
        cells = []
        for key in ("format", "sections", "entry", "base"):
            total = a[f"{key}_total"]
            cells.append("—" if total == 0 else f"{a[key]}/{total}")
        if all(cell == "—" for cell in cells):
            continue
        lines.append(f"| `{tool}` | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Окружение",
        "",
        f"- `peaudit`: {args.peaudit_version}",
        f"- `pefile`: {args.pefile_version}",
        f"- `diec`: {args.die_version}",
        f"- `manalyze`: {args.manalyze_version}",
        f"- таймаут на файл: {TIMEOUT_SECONDS} с; потоков: {args.jobs}",
        "",
        "Определения: **разобрал** — инструмент вернул модель (для `diec` — распознанный",
        "тип файла); **отказал** — вернул ошибку, не упав; **упал** — процесс завершился",
        "аварийно либо разбор умер внутри процесса (паника библиотеки, abort, сигнал);",
        f"**таймаут** — не уложился в {TIMEOUT_SECONDS} с.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def tool_version(command: list[str]) -> str:
    try:
        proc = subprocess.run(command, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    first = text(proc.stdout or proc.stderr).splitlines()
    if not first:
        return "unknown"
    # Manalyze prints "Manalyze 0.9 (…) compiled with: <library list>"; only the
    # first sentence identifies the build.
    return first[0].split(" compiled with")[0].strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=("corkami", "system32"), required=True)
    parser.add_argument("--out", required=True, help="directory for summary.csv and summary.md")
    parser.add_argument("--corkami", default="corpus/corkami/PE/bin")
    parser.add_argument("--system32", default=r"C:\Windows\System32")
    parser.add_argument(
        "--system32-csv",
        default="docs/experiments/2026-12-04-phase11/system32/summary.csv",
    )
    parser.add_argument("--xtask", default="target/debug/xtask.exe")
    parser.add_argument("--peaudit-cli", default="target/release/peaudit.exe")
    parser.add_argument("--manalyze", default=os.environ.get("MANALYZE_EXE", "manalyze.exe"))
    parser.add_argument("--diec", default=os.environ.get("DIE_DIEC", "diec.exe"))
    parser.add_argument("--tools", default=",".join(TOOLS))
    parser.add_argument("--jobs", type=int, default=JOBS)
    parser.add_argument("--limit", type=int, default=0, help="first N files only, for a smoke run")
    args = parser.parse_args()
    args.tools = tuple(part.strip() for part in args.tools.split(",") if part.strip())

    files = collect_files(args)
    if args.limit:
        files = files[: args.limit]
    print(f"{args.dataset}: {len(files)} files", flush=True)

    args.peaudit_version = (
        tool_version([args.peaudit_cli, "version"])
        if Path(args.peaudit_cli).is_file()
        else "unavailable"
    )
    args.pefile_version = pefile_version()
    args.die_version = tool_version([args.diec, "--version"]) if Path(args.diec).is_file() else "unavailable"
    args.manalyze_version = tool_version([args.manalyze, "--version"]) if Path(args.manalyze).is_file() else "unavailable"

    rows = run(files, args)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / f"{args.dataset}.csv", rows)
    write_markdown(out / f"{args.dataset}.md", args.dataset, len(files), rows, args)
    print(f"wrote {out / (args.dataset + '.csv')}")
    print(f"wrote {out / (args.dataset + '.md')}")
    return 0


def pefile_version() -> str:
    try:
        import pefile

        return str(pefile.__version__)
    except ImportError:
        return "unavailable"


if __name__ == "__main__":
    raise SystemExit(main())
