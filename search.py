
#!/usr/bin/env python3

"""
Nitro Critical Path Analysis

Output:
    research/07-critical-path-analysis.txt

Purpose:
    - Extract complete target Go function bodies.
    - Find direct textual references and probable callers.
    - Inspect lock acquisition/release inside complete functions.
    - Inspect prefetch, state isolation and canonical insertion.
    - Identify relevant struct fields and their references.
    - Collect focused execution tests.

No external Python dependencies.
"""

from __future__ import annotations

import re
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "research"
REPORT = OUTPUT_DIR / "07-critical-path-analysis.txt"


SOURCE_DIRS = [
    "execution",
    "arbnode",
    "arbos",
    "validator",
    "bold",
    "go-ethereum/core",
    "go-ethereum/eth",
    "go-ethereum/miner",
    "go-ethereum/consensus",
]


# ------------------------------------------------------------
# TARGET FUNCTIONS
# ------------------------------------------------------------

TARGET_GROUPS = {
    "1. BLOCK PRODUCTION LOCK": [
        "ExecuteNextMsg",
        "SequenceTransactions",
        "sequenceTransactionsWithBlockMutex",
        "DigestMessage",
        "digestMessageWithBlockMutex",
        "PauseReorgs",
        "ResumeReorgs",
        "Reorg",
        "ResequenceReorgedMessage",
    ],

    "2. MESSAGE DIGESTION": [
        "ExecuteNextMsg",
        "executeMessages",
        "DigestMessage",
        "digestMessageWithBlockMutex",
    ],

    "3. PREFETCH AND BLOCK CREATION": [
        "prefetchNextBlock",
        "createBlockFromNextMessage",
        "ProduceBlock",
        "ProduceBlockAdvanced",
    ],

    "4. BLOCK INSERTION AND CANONICAL HEAD": [
        "appendBlock",
        "InsertChain",
        "WriteBlockAndSetHeadWithTime",
        "WriteBlock",
        "SetHead",
        "StateAt",
        "RecoverState",
    ],

    "5. SEQUENCING": [
        "SequenceTransactions",
        "sequenceTransactionsWithBlockMutex",
        "createBlockWithRegularTxs",
        "createBlockWithTxOrderer",
        "EndSequencing",
    ],
}


LOCK_NAMES = [
    "insertionMutex",
    "blockProductionMutex",
    "reorgMutex",
    "createBlocksMutex",
]


SHARED_FIELD_PATTERN = re.compile(
    r"(?i)(state|statedb|prefetch|block|message|head|"
    r"mutex|recording|cache|current|processed|index|"
    r"sequenc|insertion|reorg)"
)


LOCK_OPERATION_PATTERN = re.compile(
    r"\.(?:Lock|Unlock|RLock|RUnlock|TryLock)\s*\("
)


STATE_OPERATION_PATTERN = re.compile(
    r"StateAt\s*\(|RecoverState\s*\(|"
    r"NewMessagePrefetchContext\s*\(|"
    r"Snapshot\s*\(|RevertToSnapshot\s*\(|"
    r"\.Copy\s*\(|IntermediateRoot\s*\(|"
    r"\.Commit\s*\("
)


CANONICAL_OPERATION_PATTERN = re.compile(
    r"InsertChain\s*\(|"
    r"WriteBlockAndSetHeadWithTime\s*\(|"
    r"WriteBlock\s*\(|"
    r"SetHead\s*\(|"
    r"SetCurrentBlock\s*\(|"
    r"CanonicalHash\s*\("
)


PREFETCH_PATTERN = re.compile(
    r"prefetch|Prefetch|speculat|Speculat|"
    r"MessagePrefetch|PrefetchContext",
    re.IGNORECASE,
)


TEST_PATTERN = re.compile(
    r"DigestMessage|ExecuteNextMsg|executeMessages|"
    r"prefetchNextBlock|createBlockFromNextMessage|"
    r"appendBlock|blockProductionMutex|insertionMutex|"
    r"reorgMutex|SequenceTransactions|EndSequencing|"
    r"parallel|concurr|canonical|StateAt|RecoverState",
    re.IGNORECASE,
)


# ------------------------------------------------------------
# REPOSITORY
# ------------------------------------------------------------

def git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def discover_go_files() -> list[Path]:
    files = []

    for directory in SOURCE_DIRS:
        base = ROOT / directory

        if not base.exists():
            continue

        for path in base.rglob("*.go"):
            if any(
                part in {"vendor", ".git"}
                for part in path.parts
            ):
                continue

            if path.name.endswith("_generated.go"):
                continue

            files.append(path)

    return sorted(set(files))


def read_sources(files: list[Path]) -> dict[Path, str]:
    result = {}

    for path in files:
        try:
            result[path] = path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            pass

    return result


# ------------------------------------------------------------
# GO LEXICAL SCANNER
# ------------------------------------------------------------

def scan_to_function_body(
    source: str,
    position: int,
) -> int | None:
    """
    position is immediately after the opening parenthesis
    of the function parameter list.

    Finds the opening brace of the function body while ignoring
    comments, strings and rune literals.

    This is a lightweight lexical scanner, not a full Go parser.
    """

    # The opening '(' has already been consumed by the regex.
    paren_depth = 1
    bracket_depth = 0

    state = "normal"
    i = position

    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""

        if state == "normal":

            if char == "/" and nxt == "/":
                state = "line_comment"
                i += 2
                continue

            if char == "/" and nxt == "*":
                state = "block_comment"
                i += 2
                continue

            if char == '"':
                state = "string"
                i += 1
                continue

            if char == "'":
                state = "rune"
                i += 1
                continue

            if char == "`":
                state = "raw_string"
                i += 1
                continue

            if char == "(":
                paren_depth += 1

            elif char == ")":
                paren_depth -= 1

            elif char == "[":
                bracket_depth += 1

            elif char == "]":
                bracket_depth -= 1

            elif (
                char == "{"
                and paren_depth == 0
                and bracket_depth == 0
            ):
                return i

            elif char == ";" and paren_depth == 0:
                return None

        elif state == "line_comment":

            if char == "\n":
                state = "normal"

        elif state == "block_comment":

            if char == "*" and nxt == "/":
                state = "normal"
                i += 2
                continue

        elif state == "string":

            if char == "\\":
                i += 2
                continue

            if char == '"':
                state = "normal"

        elif state == "rune":

            if char == "\\":
                i += 2
                continue

            if char == "'":
                state = "normal"

        elif state == "raw_string":

            if char == "`":
                state = "normal"

        i += 1

    return None


def find_matching_brace(
    source: str,
    opening: int,
) -> int | None:

    depth = 0
    state = "normal"
    i = opening

    while i < len(source):
        char = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""

        if state == "normal":

            if char == "/" and nxt == "/":
                state = "line_comment"
                i += 2
                continue

            if char == "/" and nxt == "*":
                state = "block_comment"
                i += 2
                continue

            if char == '"':
                state = "string"
                i += 1
                continue

            if char == "'":
                state = "rune"
                i += 1
                continue

            if char == "`":
                state = "raw_string"
                i += 1
                continue

            if char == "{":
                depth += 1

            elif char == "}":
                depth -= 1

                if depth == 0:
                    return i

        elif state == "line_comment":

            if char == "\n":
                state = "normal"

        elif state == "block_comment":

            if char == "*" and nxt == "/":
                state = "normal"
                i += 2
                continue

        elif state == "string":

            if char == "\\":
                i += 2
                continue

            if char == '"':
                state = "normal"

        elif state == "rune":

            if char == "\\":
                i += 2
                continue

            if char == "'":
                state = "normal"

        elif state == "raw_string":

            if char == "`":
                state = "normal"

        i += 1

    return None


# ------------------------------------------------------------
# FUNCTION EXTRACTION
# ------------------------------------------------------------

FUNCTION_PATTERN = re.compile(
    r"(?m)^[ \t]*func[ \t]+"
    r"(?:\([^()\n]*\)[ \t]*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\[[^\]\n]*\])?[ \t]*\("
)


def extract_functions(
    path: Path,
    source: str,
) -> list[dict]:

    results = []

    for match in FUNCTION_PATTERN.finditer(source):

        name = match.group(1)

        opening = scan_to_function_body(
            source,
            match.end(),
        )

        if opening is None:
            continue

        closing = find_matching_brace(
            source,
            opening,
        )

        if closing is None:
            continue

        start = match.start()
        end = closing + 1

        line = source.count("\n", 0, start) + 1
        end_line = source.count("\n", 0, end) + 1

        results.append({
            "name": name,
            "path": path,
            "line": line,
            "end_line": end_line,
            "start": start,
            "end": end,
            "code": source[start:end],
        })

    return results


def build_function_index(sources):

    index = defaultdict(list)
    by_file = defaultdict(list)

    for path, source in sources.items():

        functions = extract_functions(path, source)

        for function in functions:
            index[function["name"]].append(function)
            by_file[path].append(function)

    for path in by_file:
        by_file[path].sort(
            key=lambda item: item["start"]
        )

    return index, by_file


def enclosing_function(
    path: Path,
    line: int,
    by_file: dict,
) -> dict | None:

    candidates = []

    for function in by_file.get(path, []):

        if function["line"] <= line <= function["end_line"]:
            candidates.append(function)

    if not candidates:
        return None

    return max(
        candidates,
        key=lambda item: item["start"],
    )


# ------------------------------------------------------------
# REPORT HELPERS
# ------------------------------------------------------------

def heading(report, title):

    report.write("\n\n")
    report.write("=" * 90 + "\n")
    report.write(title + "\n")
    report.write("=" * 90 + "\n")


def location(path: Path, line: int) -> str:

    return f"{path.relative_to(ROOT).as_posix()}:{line}"


def write_full_function(report, function):

    report.write(
        f"\n--- {function['path'].relative_to(ROOT)}:"
        f"{function['line']} | {function['name']} ---\n"
    )

    report.write(function["code"])
    report.write("\n")


def find_references(symbol, sources):

    pattern = re.compile(
        rf"\b{re.escape(symbol)}\s*\("
    )

    results = []

    for path, source in sources.items():

        for number, line in enumerate(source.splitlines(), 1):

            if pattern.search(line):
                results.append(
                    (path, number, line.strip())
                )

    return results


def write_references(
    report,
    symbol,
    sources,
    by_file,
    include_callers=True,
):

    report.write(
        f"\n### TEXTUAL REFERENCES: {symbol}\n"
    )

    references = find_references(symbol, sources)

    if not references:
        report.write("No textual references found.\n")
        return

    emitted_callers = set()

    for path, line_number, line in references:

        report.write(
            f"\n{location(path, line_number)}: {line}\n"
        )

        if not include_callers:
            continue

        owner = enclosing_function(
            path,
            line_number,
            by_file,
        )

        if owner is None:

            report.write(
                "  Enclosing function not identified.\n"
            )
            continue

        key = (
            owner["path"],
            owner["start"],
            owner["end"],
        )

        if key in emitted_callers:
            continue

        emitted_callers.add(key)

        report.write(
            f"\n  PROBABLE CALLER / ENCLOSING FUNCTION: "
            f"{owner['name']} at "
            f"{owner['path'].relative_to(ROOT)}:"
            f"{owner['line']}\n"
        )

        write_full_function(report, owner)


def write_target_group(
    report,
    title,
    symbols,
    index,
    sources,
    by_file,
):

    heading(report, title)

    for symbol in symbols:

        report.write(
            f"\n\n## SYMBOL: {symbol}\n"
        )

        definitions = index.get(symbol, [])

        if not definitions:

            report.write(
                "No definition found in inspected directories.\n"
            )

        else:

            for function in definitions:
                write_full_function(report, function)

        write_references(
            report,
            symbol,
            sources,
            by_file,
            include_callers=True,
        )


# ------------------------------------------------------------
# LOCK ANALYSIS
# ------------------------------------------------------------

def write_lock_analysis(
    report,
    files,
    sources,
    by_file,
):

    heading(
        report,
        "6. LOCK ACQUISITION / RELEASE ANALYSIS",
    )

    emitted = set()

    for lock_name in LOCK_NAMES:

        report.write(
            f"\n\n## LOCK: {lock_name}\n"
        )

        pattern = re.compile(
            rf"\b{re.escape(lock_name)}\b"
        )

        found = False

        for path in files:

            source = sources.get(path, "")
            lines = source.splitlines()

            for number, line in enumerate(lines, 1):

                if not pattern.search(line):
                    continue

                found = True

                report.write(
                    f"\nREFERENCE: {location(path, number)}\n"
                    f"{line.strip()}\n"
                )

                owner = enclosing_function(
                    path,
                    number,
                    by_file,
                )

                if owner is None:
                    continue

                key = (
                    owner["path"],
                    owner["start"],
                    owner["end"],
                )

                if key in emitted:
                    continue

                emitted.add(key)

                report.write(
                    "\nENCLOSING FUNCTION:\n"
                )

                write_full_function(report, owner)

        if not found:
            report.write("No references found.\n")

    heading(
        report,
        "7. LOCK OPERATIONS IN EXECUTION FUNCTIONS",
    )

    for path, source in sources.items():

        for function in extract_functions(path, source):

            if not LOCK_OPERATION_PATTERN.search(
                function["code"]
            ):
                continue

            if not any(
                name in function["code"]
                for name in LOCK_NAMES
            ):
                continue

            write_full_function(report, function)


# ------------------------------------------------------------
# SHARED STRUCT FIELDS
# ------------------------------------------------------------

STRUCT_PATTERN = re.compile(
    r"(?m)^[ \t]*type[ \t]+"
    r"([A-Za-z_][A-Za-z0-9_]*)[ \t]+struct[ \t]*\{"
)


def extract_structs(path, source):

    results = []

    for match in STRUCT_PATTERN.finditer(source):

        opening = source.find(
            "{",
            match.start(),
            match.end(),
        )

        if opening == -1:
            continue

        closing = find_matching_brace(
            source,
            opening,
        )

        if closing is None:
            continue

        code = source[match.start():closing + 1]

        results.append({
            "name": match.group(1),
            "path": path,
            "line": source.count(
                "\n",
                0,
                match.start(),
            ) + 1,
            "code": code,
        })

    return results


def write_shared_fields(report, files, sources):

    heading(
        report,
        "8. SHARED STATE AND STRUCT FIELD DISCOVERY",
    )

    for path in files:

        source = sources.get(path, "")

        for struct in extract_structs(path, source):

            relevant_lines = []

            for line in struct["code"].splitlines():

                stripped = line.strip()

                if not stripped:
                    continue

                if stripped.startswith("//"):
                    continue

                if SHARED_FIELD_PATTERN.search(stripped):
                    relevant_lines.append(stripped)

            if not relevant_lines:
                continue

            report.write(
                f"\n--- STRUCT {struct['name']} "
                f"at {struct['path'].relative_to(ROOT)}:"
                f"{struct['line']} ---\n"
            )

            for line in relevant_lines:
                report.write(line + "\n")


# ------------------------------------------------------------
# OPERATIONAL PATHS
# ------------------------------------------------------------

def write_operation_contexts(
    report,
    title,
    pattern,
    files,
    sources,
    by_file,
):

    heading(report, title)

    regex = re.compile(pattern)
    emitted = set()

    for path in files:

        lines = sources.get(path, "").splitlines()

        for number, line in enumerate(lines, 1):

            if not regex.search(line):
                continue

            report.write(
                f"\nREFERENCE: {location(path, number)}\n"
                f"{line.strip()}\n"
            )

            owner = enclosing_function(
                path,
                number,
                by_file,
            )

            if owner is None:
                continue

            key = (
                owner["path"],
                owner["start"],
                owner["end"],
            )

            if key in emitted:
                continue

            emitted.add(key)

            write_full_function(report, owner)


# ------------------------------------------------------------
# PREFETCH DISCOVERY
# ------------------------------------------------------------

def write_prefetch_analysis(
    report,
    files,
    sources,
    by_file,
):

    heading(
        report,
        "10. PREFETCH AND SPECULATIVE EXECUTION DISCOVERY",
    )

    emitted = set()

    for path in files:

        lines = sources.get(path, "").splitlines()

        for number, line in enumerate(lines, 1):

            if not PREFETCH_PATTERN.search(line):
                continue

            report.write(
                f"\nREFERENCE: {location(path, number)}\n")
   
