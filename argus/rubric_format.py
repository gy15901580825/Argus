"""Offline shape checks for built-in judge rubrics."""

_SECTIONS = ("Applies when", "Decision order", "Bands", "Boundary examples", "Severity")
_VERDICTS = ("pass", "warn", "fail")


def _sections(text: str) -> list[tuple[str, list[str]]]:
    sections: list[tuple[str, list[str]]] = []
    body: list[str] = []
    fence = ""
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if len(line) - len(stripped) <= 3:
            if fence:
                marker = stripped.rstrip()
                if marker.startswith(fence) and not marker.strip(fence[0]):
                    fence = ""
                continue
            if stripped.startswith(("```", "~~~")):
                fence = stripped[:len(stripped) - len(stripped.lstrip(stripped[0]))]
                body.append(line)
                continue
            hashes, title = _split_marker(stripped)
            if hashes and len(hashes) <= 6 and not hashes.strip("#"):
                body = []
                sections.append((f"{hashes} {title.strip()}", body))
                continue
        if not fence:
            body.append(line)
    return sections


def _split_marker(line: str) -> tuple[str, str]:
    parts = line.split(maxsplit=1)
    if not parts:
        return "", ""
    return parts[0], parts[1].strip() if len(parts) == 2 else ""


def _decision_items(lines: list[str]) -> list[str]:
    items: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        marker, item = _split_marker(line)
        if marker == f"{len(items) + 1}." and item and not line.startswith("    "):
            items.append(item)
        elif items and line.startswith("   "):
            items[-1] += f" {line.strip()}"
        else:
            return []
    return items


def check_rubric_format(text: str) -> list[str]:
    """Return the rubric template violations, if any."""
    parsed = _sections(text)
    sections = dict(parsed)
    required = [f"## {name}" for name in _SECTIONS]
    missing = [heading for heading in required if heading not in sections]
    if missing:
        return [f"Missing heading {heading}." for heading in missing]

    headings = [heading for heading, _ in parsed]
    if [heading for heading in headings if heading in required] != required:
        return ["Rubric sections are out of order or repeated."]

    problems: list[str] = []
    bands_start = headings.index("## Bands")
    bands_end = headings.index("## Boundary examples")
    bands = [
        (heading, body) for heading, body in parsed[bands_start + 1:bands_end]
        if heading.startswith("### ")
    ]
    band_names = {heading for heading, _ in bands}
    if len(bands) != len(band_names):
        problems.append("## Bands must contain only one heading per verdict.")
    for index in range(headings.index(required[0]) + 1, headings.index(required[-1])):
        heading = headings[index]
        if heading not in required and not (bands_start < index < bands_end and heading in band_names):
            problems.append(f"Unexpected heading {heading} between rubric sections.")

    for heading in ("## Applies when", "## Severity"):
        if not any(line.strip() for line in sections[heading]):
            problems.append(f"{heading} must not be empty.")

    items = _decision_items(sections["## Decision order"])
    verdicts = set()
    if not items:
        problems.append("## Decision order must contain a numbered list starting at 1.")
    for number, item in enumerate(items, 1):
        condition, arrow, verdict = item.rpartition("→")
        verdict = verdict.strip()
        if verdict.startswith("`") and verdict.endswith("`"):
            verdict = verdict[1:-1]
        if not arrow or not condition.strip() or verdict not in _VERDICTS:
            problems.append(f"Decision item {number} must end with → pass, → warn or → fail.")
        else:
            verdicts.add(verdict)
    if items and items[-1].split()[0].rstrip(",:") != "Otherwise":
        problems.append("The last decision item must start with Otherwise.")

    for verdict in _VERDICTS:
        heading = f"### {verdict}"
        if verdict in verdicts and heading not in band_names:
            problems.append(f"Missing band {heading} for the {verdict} decision.")
    for heading, body in bands:
        if heading[4:] not in verdicts:
            problems.append(f"Unexpected band {heading} without a matching decision.")
        if not any(line.strip() for line in body):
            problems.append(f"{heading} must not be empty.")

    for line in sections["## Boundary examples"]:
        marker, item = _split_marker(line)
        ordered = marker.endswith((".", ")")) and marker[:-1].isdigit()
        if item and (ordered or marker in ("-", "+", "*")) and not line.startswith("    "):
            break
    else:
        problems.append("## Boundary examples must contain a non-empty list.")

    return problems
