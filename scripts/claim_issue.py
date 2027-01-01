#!/usr/bin/env python3
"""Assign help wanted issues to people who claim them, and free expired claims.

Run by .github/workflows/claim.yml. GITHUB_EVENT_NAME picks the mode: issue_comment
handles one comment, anything else does the daily pass. Nothing is written to GitHub
unless DRY_RUN is exactly "false".

Preview the daily pass from a checkout:

    GITHUB_REPOSITORY=owner/repo GITHUB_TOKEN=... python scripts/claim_issue.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

LABEL = "help wanted"
BOT = "github-actions[bot]"
MAX_CLAIMS = 2
REMIND_AFTER = timedelta(days=5)
FREE_AFTER = timedelta(days=7)
REMINDER_NOTICE = timedelta(days=2)
CLAIM_LIMIT_START = datetime(2026, 12, 29, tzinfo=timezone.utc)
CLAIM_LIMIT_REMIND_AFTER = timedelta(days=10)
CLAIM_LIMIT = timedelta(days=14)

# "?" is left out on purpose: "claiming?" is a question.
_CLAIM = re.compile(r"(?:/?claim|claiming)[\s.,!:;…。！，]*|claiming(?:\s*[.,!:;…—–。！，]|\s+-\s).*", re.IGNORECASE)
# An unclosed HTML comment hides the rest of the text, as it does on GitHub.
_HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)

# Plain sentences such as "I'd like to take this one". A missed claim costs a second comment, a
# wrong one takes the issue from everybody else, so anything unclear is not a claim.
_THIS = r"(?:this|it)(?:\s+(?:one|issue|probe))?"
_INTENT = re.compile(
    # Starts a sentence or a clause, so "when can I ..." and "he'd be happy to ..." do not match.
    r"(?:^|[,;:!\u2014\u2013]\s*|\s-\s+|\b(?:and|so)\s+"
    r"|^(?:(?:hi|hello|hey|yes|sure|ok|okay|thanks|also|please)(?:\s+@?[\w-]+)?|@[\w-]+)\s+)"
    r"(?:(?P<ask>(?:can|could|may)\s+i)"
    r"|(?:i'd|i\s+would)\s+(?:(?:really|also)\s+)?(?:like|love)\s+to|i\s+want\s+to|i'll|i\s+will|let\s+me"
    r"|(?:(?:i'm|i\s+am|i'd\s+be|i\s+would\s+be)\s+)?happy\s+to)\s+"
    rf"(?:take(?:\s+on)?\s+{_THIS}(?:\s+on)?|pick\s+{_THIS}\s+up"
    rf"|(?:work\s+on|pick\s+up|claim|do|tackle|implement)\s+{_THIS})"
    r"(?:\s+(?:please|now|today|tomorrow|next|this\s+week(?:end)?))?"
    # The object has to end here: not "take this opportunity" or "take it up with them".
    r"(?=\s*(?:$|[.,!?;:\u2026\u2014\u2013\u2600-\u27bf\U0001f300-\U0001faff])|\s+-\s"
    r"|\s+and\s+(?:i|will|add|open|send|submit|write|start|implement)\b)",
    re.IGNORECASE,
)
_POLITE_END = re.compile(
    r"[\s,]*(?:(?:please|thanks|(?:is|would)\s+(?:that|it)(?:\s+be)?\s+(?:ok|okay|fine|alright))[\s,]*)?[.!?]*",
    re.IGNORECASE,
)
# A negation, a condition or another person anywhere in the sentence.
_DOUBT = re.compile(
    r"\b(?:not|\w+n't|cant|dont|wont|never|cannot|no|if|unless|once|after|when|whenever|until|till|before|assuming"
    r"|provided|but|however|though|although|maybe|perhaps|eventually|someday|later|else"
    r"|(?:some|any|no|every)(?:one|body))\b",
    re.IGNORECASE,
)
# Said before the claim, these make "it" something other than this issue, or the words someone else's.
_OTHER_TOPIC = re.compile(
    r"\b(?:prs?|pull\s+requests?|review(?:s|ed|ing)?|said|says|asked|wrote|told)\b|#\d|/(?:issues|pull)/\d",
    re.IGNORECASE,
)


# --- Decisions: plain data in, plain data out ---------------------------------


@dataclass(frozen=True)
class Action:
    kind: str  # "assign", "reply", "remind" or "free"
    login: str
    body: str


def is_claim(text: str | None) -> bool:
    lines = (text or "").strip().splitlines()
    if not lines:
        return False
    return _CLAIM.fullmatch(lines[0].strip()) is not None or wants_the_work(text)


def first_paragraph(text: str) -> str:
    """The writer's own words in the first paragraph, on one line, without quotes and code."""
    words: list[str] = []
    for line in _HTML_COMMENT.sub(" ", text).splitlines():
        if not line.strip():
            if words:
                break
            continue
        # Markdown keeps the lines after a quote marker in the quote, up to the next blank line.
        if line.lstrip().startswith((">", "```", "~~~")) or (not words and line.startswith(("    ", "\t"))):
            break
        words.append(line.strip())
    paragraph = " ".join(words).replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r'`[^`]*`|"[^"]*"|~~[^~]*~~', "(quoted)", paragraph).replace("*", "")


def wants_the_work(text: str) -> bool:
    paragraph = first_paragraph(text)
    if len(paragraph) > 2000 or re.search(r"<\w", paragraph):
        return False
    before = ""
    for sentence in re.split(r"(?<=[.!?\u2026])\s+", paragraph):
        found = _INTENT.search(sentence)
        if found and not _DOUBT.search(sentence) and not _OTHER_TOPIC.search(before + sentence[: found.start()]):
            asks = found["ask"] or sentence.endswith("?")
            # A question that goes on is about the issue: "Can I do this, or is it blocked?"
            if not asks or _POLITE_END.fullmatch(sentence[found.end() :]):
                return True
        before += sentence + " "
    return False


def login_of(item: dict) -> str:
    return ((item.get("user") or {}).get("login") or "").lower()


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def is_open_help_wanted(issue: dict) -> bool:
    labels = {label["name"].lower() for label in issue["labels"]}
    return issue["state"] == "open" and "pull_request" not in issue and LABEL in labels


def pr_links(pr: dict, repo: str, number: int, *, any_mention: bool = False) -> bool:
    """Whether the PR text closes the issue, or with any_mention refers to it at all."""
    text = _HTML_COMMENT.sub("", pr.get("body") or "")
    name = re.escape(repo)
    ref = rf"(?:(?<![\w/-])(?:{name})?#|https://github\.com/{name}/issues/){number}(?!\w)"
    keyword = "" if any_mention else r"(?<![\w-])(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+"
    return re.search(keyword + ref, text, re.IGNORECASE) is not None


def has_own_pr(prs: list[dict], repo: str, number: int, login: str) -> bool:
    # Generous on purpose: "Part of #N" is enough to keep your own claim.
    return any(login_of(pr) == login.lower() and pr_links(pr, repo, number, any_mention=True) for pr in prs)


def claims_without_pr(assigned: list[dict], prs: list[dict], repo: str, login: str) -> list[int]:
    return sorted(
        i["number"] for i in assigned if is_open_help_wanted(i) and not has_own_pr(prs, repo, i["number"], login)
    )


def posted_by_us(comments: list[dict], marker: str) -> list[dict]:
    # Anyone can paste a marker, so the author has to be the workflow's own account.
    return [c for c in comments if login_of(c) == BOT and (c.get("body") or "").rstrip().endswith(marker)]


def reply_marker(comment_id: int) -> str:
    return f"<!-- argus-claim:reply:{comment_id} -->"


def reminder_marker(login: str) -> str:
    return f"<!-- argus-claim:reminder:{login.lower()} -->"


def decide_claim(
    comment: dict, issue: dict, comments: list[dict], prs: list[dict], assigned: list[dict], repo: str
) -> Action | None:
    """What to do about one new comment. `assigned` is the commenter's open issues."""
    user = comment.get("user") or {}
    login = user.get("login") or ""
    if not login or user.get("type") == "Bot" or not is_open_help_wanted(issue) or not is_claim(comment.get("body")):
        return None
    marker = reply_marker(comment["id"])
    if posted_by_us(comments, marker):
        return None

    number = issue["number"]
    holders = [a["login"] for a in issue["assignees"]]
    if login.lower() in {h.lower() for h in holders}:
        return None

    open_list = f"https://github.com/{repo}/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22+no%3Aassignee"
    elsewhere = f"These `{LABEL}` issues have no assignee yet: {open_list}"
    if holders:
        verb = "is" if len(holders) == 1 else "are"
        names = " and ".join(f"`{h}`" for h in holders)
        text = f"Thanks for offering, @{login}. {names} {verb} already assigned to this one.\n\n{elsewhere}"
        return Action("reply", login, f"{text}\n\n{marker}")
    others = sorted(pr["number"] for pr in prs if login_of(pr) != login.lower() and pr_links(pr, repo, number))
    if others:
        text = f"Thanks for offering, @{login}. There is already an open PR for this one: #{others[0]}.\n\n{elsewhere}"
        return Action("reply", login, f"{text}\n\n{marker}")

    held = claims_without_pr(assigned, prs, repo, login)
    if len(held) >= MAX_CLAIMS and not has_own_pr(prs, repo, number, login):
        text = (
            f"Thanks, @{login}. You already have {len(held)} claims without a PR: "
            f"{', '.join(f'#{n}' for n in held)}. The limit is {MAX_CLAIMS}, so this one stays open for now.\n\n"
            "Once one of them has an open PR that links it, comment `claiming` here again."
        )
        return Action("reply", login, f"{text}\n\n{marker}")

    text = (
        f"Thanks, @{login}. This one is yours, and the issue is assigned to you.\n\n"
        f"Please open a draft PR early with `Closes #{number}` in its description. "
        "The claim stays yours while that PR is open. Without a PR, the claim is freed after "
        f"{FREE_AFTER.days} days with no comment from you here. You will get a reminder first. "
        f"The {CLAIM_LIMIT.days}-day PR deadline applies even if you keep commenting. "
        f"The deadline reminder is due on day {CLAIM_LIMIT_REMIND_AFTER.days} and gives you at least "
        f"{REMINDER_NOTICE.days} days' notice."
    )
    return Action("assign", login, f"{text}\n\n{marker}")


def decide_daily(
    issue: dict,
    events: list[dict],
    comments: list[dict],
    prs: list[dict],
    protected: set[str],
    repo: str,
    now: datetime,
) -> list[Action]:
    """Reminders and releases for one issue. `protected` holds the owner and collaborators, in lower case."""
    logins = [a["login"] for a in issue["assignees"]]
    if not is_open_help_wanted(issue) or any(login.lower() in protected for login in logins):
        return []
    number = issue["number"]
    actions = []
    for login in logins:
        if has_own_pr(prs, repo, number, login):
            continue
        assignments = [
            parse_time(e["created_at"])
            for e in events
            if e["event"] == "assigned" and (e.get("assignee") or {}).get("login", "").lower() == login.lower()
        ]
        if not assignments:
            continue  # Without the assignment date there is no safe way to call the claim old.
        claimed_at = max(assignments)
        started_at = max(claimed_at, CLAIM_LIMIT_START)
        deadline = started_at + CLAIM_LIMIT
        # Key this reminder to the assignment so comments do not reset it and a new claim gets its own.
        limit_marker = f"<!-- argus-claim:limit-reminder:{login.lower()}:{claimed_at.isoformat()} -->"
        limit_reminders = posted_by_us(comments, limit_marker)
        if now >= deadline and limit_reminders and (
            now - min(parse_time(c["created_at"]) for c in limit_reminders) >= REMINDER_NOTICE
        ):
            text = (
                f"The {CLAIM_LIMIT.days}-day claim has ended, so this issue is open again.\n\n"
                f"Thanks for your interest, @{login}. You're welcome to claim it again later."
            )
            actions.append(Action("free", login, f"{text}\n\n<!-- argus-claim:freed:{login.lower()} -->"))
            continue

        activity = [claimed_at]
        activity += [parse_time(c["created_at"]) for c in comments if login_of(c) == login.lower()]
        last = max(activity)
        idle = now - last
        if now < deadline and idle >= REMIND_AFTER:
            marker = reminder_marker(login)
            # A reminder from before the last activity belongs to an earlier quiet spell.
            reminders = [t for c in posted_by_us(comments, marker) if (t := parse_time(c["created_at"])) >= last]
            if not reminders:
                free_on = max(last + FREE_AFTER, now + REMINDER_NOTICE).astimezone(timezone.utc)
                text = (
                    f"Hi @{login}, are you still working on this? "
                    f"There has been no update from you here for {idle.days} days.\n\n"
                    f"To keep the claim, leave a comment or open a draft PR with `Closes #{number}` in its description. "
                    f"Otherwise the issue is freed for someone else on {free_on:%Y-%m-%d} (UTC) or shortly after."
                )
                actions.append(Action("remind", login, f"{text}\n\n{marker}"))
            elif idle > FREE_AFTER and now - min(reminders) >= REMINDER_NOTICE:
                text = (
                    f"There has been no update on this claim for {idle.days} days, so @{login} is no longer assigned.\n\n"
                    f"Thanks for your interest, @{login}. If you still want to work on it, comment `claiming` again."
                )
                actions.append(Action("free", login, f"{text}\n\n<!-- argus-claim:freed:{login.lower()} -->"))
                continue

        if now >= started_at + CLAIM_LIMIT_REMIND_AFTER and not limit_reminders:
            free_on = max(deadline, now + REMINDER_NOTICE).astimezone(timezone.utc)
            text = (
                f"Hi @{login}, a quick reminder that without a PR for this issue, "
                f"your claim will be freed on {free_on:%Y-%m-%d} (UTC) or shortly after.\n\n"
                f"A draft PR with `Closes #{number}` in its description is enough to keep the claim."
            )
            actions.append(Action("remind", login, f"{text}\n\n{limit_marker}"))
    return actions


# --- GitHub -------------------------------------------------------------------


class ApiError(Exception):
    pass


class GitHub:
    def __init__(self, repo: str, token: str, *, dry_run: bool = True) -> None:
        self.repo = repo
        self.dry_run = dry_run
        self._token = token

    def request(self, method: str, path: str, data: dict | None = None):
        if self.dry_run and method != "GET":
            raise ApiError(f"refused {method} {path}: this is a dry run")
        return self._send(method, f"/repos/{self.repo}{path}", data)

    def _send(self, method: str, path: str, data: dict | None):
        base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        request = urllib.request.Request(
            base + path,
            method=method,
            data=None if data is None else json.dumps(data).encode(),
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
        )
        # Unredirected, so the token never follows a redirect to another host.
        request.add_unredirected_header("Authorization", f"Bearer {self._token}")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            raise ApiError(f"{method} {path} returned HTTP {error.code}") from None
        except (OSError, ValueError) as error:
            raise ApiError(f"{method} {path} failed: {type(error).__name__}") from None

    def pages(self, path: str) -> list[dict]:
        items: list[dict] = []
        page = 1
        while True:
            batch = self.request("GET", f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            items += batch
            if len(batch) < 100:
                return items
            page += 1

    def open_prs(self) -> list[dict]:
        return self.pages("/pulls?state=open")

    def comments(self, number: int) -> list[dict]:
        return self.pages(f"/issues/{number}/comments")

    def help_wanted(self, assignee: str) -> list[dict]:
        return self.pages(f"/issues?state=open&labels={quote(LABEL)}&assignee={quote(assignee)}")

    def is_protected(self, login: str) -> bool:
        if login.lower() == self.repo.split("/")[0].lower():
            return True
        # Everyone reads a public repository, so "read" does not mean collaborator.
        found = self.request("GET", f"/collaborators/{quote(login)}/permission")
        return found["permission"] not in ("read", "none") or found.get("role_name") not in ("read", "none")

    def _assignees(self, method: str, number: int, login: str) -> set[str]:
        issue = self.request(method, f"/issues/{number}/assignees", {"assignees": [login]})
        return {a["login"].lower() for a in issue["assignees"]}

    def assign(self, number: int, login: str) -> None:
        # GitHub answers 201 and drops the name when the person cannot be assigned.
        if login.lower() not in self._assignees("POST", number, login):
            raise ApiError(f"GitHub did not assign {login} to #{number}")

    def unassign(self, number: int, login: str) -> None:
        if login.lower() in self._assignees("DELETE", number, login):
            raise ApiError(f"GitHub did not remove {login} from #{number}")

    def reply(self, number: int, body: str) -> None:
        self.request("POST", f"/issues/{number}/comments", {"body": body})


def apply(github: GitHub, number: int, action: Action) -> None:
    prefix = "dry run, would " if github.dry_run else ""
    print(f"#{number}: {prefix}{action.kind} {action.login}")
    if github.dry_run:
        print(action.body + "\n")
        return
    # Change the assignment first, so that a comment never describes a change that failed.
    if action.kind == "assign":
        github.assign(number, action.login)
    elif action.kind == "free":
        github.unassign(number, action.login)
    github.reply(number, action.body)


def handle_comment(github: GitHub, event: dict) -> None:
    comment, number = event["comment"], event["issue"]["number"]
    if "pull_request" in event["issue"] or not is_claim(comment.get("body")):
        print(f"#{number}: not a claim")
        return
    login = (comment.get("user") or {}).get("login") or ""
    # The event is a snapshot from before this run waited its turn, so read the issue again.
    issue = github.request("GET", f"/issues/{number}")
    action = decide_claim(
        comment, issue, github.comments(number), github.open_prs(), github.help_wanted(login), github.repo
    )
    if action is None:
        print(f"#{number}: nothing to do")
    else:
        apply(github, number, action)


def handle_daily(github: GitHub, now: datetime) -> bool:
    """Returns False when any issue could not be handled."""
    prs = github.open_prs()
    ok = True
    for issue in github.help_wanted("*"):
        number = issue["number"]
        try:
            protected = {a["login"].lower() for a in issue["assignees"] if github.is_protected(a["login"])}
            events = github.pages(f"/issues/{number}/events")
            actions = decide_daily(issue, events, github.comments(number), prs, protected, github.repo, now)
            if not actions:
                print(f"#{number}: nothing to do")
            for action in actions:
                apply(github, number, action)
        except ApiError as error:
            print(f"#{number}: skipped, {error}")
            ok = False
    return ok


def main() -> int:
    github = GitHub(
        os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"], dry_run=os.environ.get("DRY_RUN") != "false"
    )
    try:
        if os.environ.get("GITHUB_EVENT_NAME") == "issue_comment":
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as file:
                handle_comment(github, json.load(file))
            return 0
        return 0 if handle_daily(github, datetime.now(timezone.utc)) else 1
    except ApiError as error:
        print(f"failed: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
