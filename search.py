
#!/usr/bin/env python3

import os
import re
import subprocess
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "research"
REPORT = OUTPUT_DIR / "06-critical-path.txt"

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

TARGETS = {
    "A. MESSAGE EXECUTION": [
        "ExecuteNextMsg",
        "executeMessages",
        "GetProcessedMessageCount",
        "GetHeadMessageIndex",
    ],
    "B. BLOCK PRODUCTION AND MESSAGE DIGESTION": [
        "DigestMessage",
        "digestMessageWithBlockMutex",
        "createBlockFromNextMessage",
        "prefetchNextBlock",
        "appendBlock",
    ],
    "C. CANONICAL STATE AND BLOCK INSERTION": [
        "StateAt",
        "RecoverState",
        "InsertChain",
        "WriteBlockAndSetHeadWithTime",
        "WriteBlock",
        "SetHead",
    ],
    "E. SEQUENCING AND TRANSACTION ORDERING": [
        "SequenceTransactions",
        "createBlockWithRegularTxs",
        "createBlockWithTxOrderer",
        "EndSequencing",
        "StartBlock",
        "NextQueueItem",
        "TakeRemaining",
        "OnTxInclusion",
        "OnNonceGapResolved",
    ],
}

LOCKS = [
    "insertionMutex",
    "blockProductionMutex",
    "reorgMutex",
]

OTHER_PATTERNS = {
    "F. STATE ISOLATION, SNAPSHOTS AND PREFETCH": (
        r"StateAt\(|RecoverState\(|StateDB.*Copy|"
        r"\.Copy\(\)|Snapshot\(\)|RevertToSnapshot|"
        r"MessagePrefetchContext|prefetchNextBlock|"
        r"prefetchBlock|NewMessagePrefetchContext"
    ),
    "G. CANONICAL HEAD AND PERSISTENCE": (
        r"WriteBlockAndSetHead|InsertChain|SetHead\(|"
        r"CurrentBlock\(|SetCurrentBlock|CanonicalHash|"
        r"StateRoot|IntermediateRoot|Commit\("
    ),
    "H. REORG AND ALTERNATIVE EXECUTION PATHS": (
        r"PauseReorgs|ResumeReorgs|Reorg\(|"
        r"ResequenceReorgedMessage|Rewind|Rollback|"
        r"ReplayBlockTransactions|ReplayTransaction|RecoverState"
    ),
    "I. CONCURRENCY AND SYNCHRONIZATION": (
        r"TryLock\(|\.Lock\(\)|\.Unlock\(\)|"
        r"RLock\(\)|RUnlock\(\)|go func|WaitGroup|errgroup"
    ),
}

TEST_PATTERN = (
    r"DigestMessage|ExecuteNextMsg|executeMessages|"
    r"prefetchNextBlock|createBlockFromNextMessage|"
    r"appendBlock|insertionMutex|blockProductionMutex|"
    r"reorgMutex|SequenceTransactions|EndSequencing|"
    r"parallel|concurr|canonical|StateAt"
)

# ---------------------------------------------------------------------
# Go source discovery
# ---------------------------------------------------------------------

def source_files():
    files = []

    for directory in SOURCE_DIRS:
        base = ROOT / directory

        if not base.exists():
            continue

        for path in base.rglob("*.go"):
            if any(part in {"vendor", ".git"} for part in path.parts):
                continue

            if path.name.endswith("_generated.go"):
                continue

            files.append(path)

    return sorted(set(files))


# ---------------------------------------------------------------------
# Go lexical scanner
# Handles braces while ignoring comments and string literals.
# ---------------------------------------------------------------------

def find_matching_brace(source, opening):
    depth = 0
    i = opening
    state = "normal"
    raw_string = False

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


def extract_functions(path, source):
    results = []

    # Go function declarations, including methods with receivers.
    pattern = re.compile(
        r"(?m)^[ \t]*func[ \t]+"
        r"(?:\([^()\n]*\)[ \t]*)?"
        r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*\("
    )

    for match in pattern.finditer(source):
        name = match.group(1)

        opening = source.find("{", match.end())

        if opening == -1:
            continue

        # Avoid mistaking an interface declaration or multiline signature
        # for a function body.
        semicolon = source.find(";", match.end(), opening)
        if semicolon != -1:
            continue

        closing = find_matching_brace(source, opening)

        if closing is None:
            continue

        start = match.start()
        end = closing + 1

        line = source.count("\n", 0, start) + 1

        results.append({
            "name": name,
            "path": path.relative_to(ROOT).as_posix(),
            "line": line,
            "start": start,
            "end": end,
            "code": source[start:end],
        })

    return results


# ---------------------------------------------------------------------
# Source loading and function indexing
# ---------------------------------------------------------------------

def load_sources(files):
    sources = {}

    for path in files:
        try:
            sources[path] = path.read_text(
                encoding="utf-8",
                errors="replace"
            )
        except OSError:
            continue

    return sources


def build_function_index(sources):
    index = {}

    for path, source in sources.items():
        for function in extract_functions(path, source):
            index.setdefault(function["name"], []).append(function)

    return index


# ---------------------------------------------------------------------
# Report helpers
# ---------------------------------------------------------------------

def write_function_section(report, title, symbols, index, sources):
    report.write("\n\n" + "=" * 80 + "\n")
    report.write(title + "\n")
    report.write("=" * 80 + "\n")

    for symbol in symbols:
        report.write(f"\n\n### {symbol}\n")

        definitions = index.get(symbol, [])

        if not definitions:
            report.write("No definition found.\n")
            continue

        for function in definitions:
            report.write(
                f"\n--- DEFINITION: {function['path']}:"
                f"{function['line']} ---\n"
            )
            report.write(function["code"])
            report.write("\n")

        report.write(f"\n--- REFERENCES: {symbol} ---\n")

        for path, source in sources.items():
            lines = source.splitlines()

            for number, line in enumerate(lines, 1):
                if re.search(
                    rf"\b{re.escape(symbol)}\s*\(",
                    line
                ):
                    report.write(
                        f"{path.relative_to(ROOT)}:{number}: {line.strip()}\n"
                    )


def write_pattern_section(report, title, pattern, files, sources):
    report.write("\n\n" + "=" * 80 + "\n")
    report.write(title + "\n")
    report.write("=" * 80 + "\n")

    regex = re.compile(pattern)

    for path in files:
        source = sources.get(path, "")
        lines = source.splitlines()

        matched = [
            number for number, line in enumerate(lines)
            if regex.search(line)
        ]

        if not matched:
            continue

        report.write(f"\n--- {path.relative_to(ROOT)} ---\n")

        emitted = set()

        for number in matched:
            start = max(0, number - 5)
            end = min(len(lines), number + 6)

            for index in range(start, end):
                if index not in emitted:
                    report.write(
                        f"{index + 1:6}: {lines[index]}\n"
                    )
                    emitted.add(index)

            report.write("...\n")


def write_test_section(report, files, sources):
    report.write("\n\n" + "=" * 80 + "\n")
    report.write("J. EXECUTION TESTS\n")
    report.write("=" * 80 + "\n")

    regex = re.compile(TEST_PATTERN, re.IGNORECASE)

    for path in files:
        if not path.name.endswith("_test.go"):
            continue

        lines = sources.get(path, "").splitlines()

        matched = [
            number for number, line in enumerate(lines)
            if regex.search(line)
        ]

        if not matched:
            continue

        report.write(f"\n--- {path.relative_to(ROOT)} ---\n")

        emitted = set()

        for number in matched:
            for index in range(
                max(0, number - 4),
                min(len(lines), number + 5)
            ):
                if index not in emitted:
                    report.write(
                        f"{index + 1:6}: {lines[index]}\n"
                    )
                    emitted.add(index)

            report.write("...\n")


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------

def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    files = source_files()
    sources = load_sources(files)
    index = build_function_index(sources)

    with REPORT.open("w", encoding="utf-8") as report:
        report.write("# NITRO CRITICAL EXECUTION PATH\n")
        report.write(
            f"Generated: {datetime.now(timezone.utc).isoformat()}\n"
        )
        report.write(f"Nitro commit: {git_commit()}\n")
        report.write(f"Go files inspected: {len(files)}\n")

        for title, symbols in TARGETS.items():
            write_function_section(
                report, title, symbols, index, sources
            )

        report.write("\n\n" + "=" * 80 + "\n")
        report.write("D. LOCKS AND SYNCHRONIZATION\n")
        report.write("=" * 80 + "\n")

        for lock in LOCKS:
            write_pattern_section(
                report,
                f"Lock references: {lock}",
                re.escape(lock),
                files,
                sources
            )

        for title, pattern in OTHER_PATTERNS.items():
            write_pattern_section(
                report, title, pattern, files, sources
            )

        write_test_section(report, files, sources)

    print(f"Report generated: {REPORT}")
    print(f"Lines: {sum(1 for _ in REPORT.open(encoding='utf-8'))}")
    print(f"Size: {REPORT.stat().st_size} bytes")


def git_commit():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return "unknown"


if __name__ == "__main__":
    main()
