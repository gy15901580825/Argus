"""Tests for scripts/claim_issue.py and .github/workflows/claim.yml, against an in-memory GitHub."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("claim_issue", ROOT / "scripts/claim_issue.py")
claim_issue = importlib.util.module_from_spec(SPEC)
sys.modules["claim_issue"] = claim_issue
SPEC.loader.exec_module(claim_issue)

REPO = "acme/widgets"
NOW = datetime(2026, 3, 20, 12, 0, tzinfo=timezone.utc)
BOT = "github-actions[bot]"


def ago(*, now=NOW, **delta) -> str:
    return (now - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeGitHub(claim_issue.GitHub):
    def __init__(self, dry_run=False):
        super().__init__(REPO, "unused", dry_run=dry_run)
        self.now = NOW
        self.issues, self.prs, self.threads, self.events = {}, [], {}, {}
        self.collaborators = {"helper": "write"}
        self.unassignable, self.permission_error, self.keep_assignees = set(), False, False
        self.writes = []
        self.next_id = 1000

    def issue(self, number, *assignees, assigned=None, labels=("help wanted",), state="open", **extra):
        self.issues[number] = {
            "number": number,
            "state": state,
            "labels": [{"name": name} for name in labels],
            "assignees": [{"login": a} for a in assignees],
            **extra,
        }
        self.threads[number] = []
        self.events[number] = [
            {"event": "assigned", "assignee": {"login": a}, "created_at": assigned or ago(hours=1)} for a in assignees
        ]

    def pr(self, number, login, body, *, draft=False):
        self.prs.append({"number": number, "user": {"login": login}, "body": body, "draft": draft})

    def comment(self, number, login, body, at=None, kind="User"):
        self.next_id += 1
        item = {"id": self.next_id, "user": {"login": login, "type": kind}, "body": body, "created_at": at or ago()}
        self.threads[number].append(item)
        return item

    def claim(self, number, login, body="claiming", kind="User"):
        """Post a comment and handle its event. Returns the event, for reruns."""
        event = {"comment": self.comment(number, login, body, kind=kind), "issue": self.issues[number]}
        event = json.loads(json.dumps(event))
        claim_issue.handle_comment(self, event)
        return event

    def assigned(self, number):
        return [a["login"] for a in self.issues[number]["assignees"]]

    def replies(self, number):
        return [c["body"] for c in self.threads[number] if c["user"]["login"] == BOT]

    def _send(self, method, path, data):
        url = urlsplit(path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        assert url.path.startswith(f"/repos/{REPO}/")
        parts = url.path.removeprefix(f"/repos/{REPO}/").split("/")
        if method == "GET":
            found = self._get(parts, query)
            if isinstance(found, list):
                size, page = int(query["per_page"]), int(query["page"])
                found = found[(page - 1) * size : page * size]
            return json.loads(json.dumps(found))
        self.writes.append((method, path, data))
        number = int(parts[1])
        if parts[2] == "comments":
            return self.comment(number, BOT, data["body"], at=ago(now=self.now), kind="Bot")
        names = data["assignees"]
        if method == "POST":
            new = [n for n in names if n not in self.unassignable]
            self.issues[number]["assignees"] += [{"login": n} for n in new]
        elif not self.keep_assignees:
            self.issues[number]["assignees"] = [a for a in self.issues[number]["assignees"] if a["login"] not in names]
        return self.issues[number]

    def _get(self, parts, query):
        if parts == ["pulls"]:
            assert query["state"] == "open"
            return self.prs
        if parts == ["issues"]:
            assert (query["state"], query["labels"]) == ("open", "help wanted")
            who = query["assignee"]
            return [
                i
                for i in self.issues.values()
                if claim_issue.LABEL in [x["name"] for x in i["labels"]]
                and i["state"] == "open"
                and any(who in ("*", a["login"]) for a in i["assignees"])
            ]
        if parts[0] == "collaborators":
            if self.permission_error:
                raise claim_issue.ApiError("HTTP 403")
            role = self.collaborators.get(parts[1], "read")
            return {"permission": "read" if role == "triage" else role, "role_name": role}
        number = int(parts[1])
        if len(parts) == 2:
            return self.issues[number]
        return {"comments": self.threads, "events": self.events}[parts[2]][number]


@pytest.fixture
def gh():
    return FakeGitHub()


# --- What counts as a claim ---------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "claiming",
        "claim",
        "/claim",
        "  Claiming  ",
        "CLAIM.",
        "claiming!!",
        "/claim .",
        "Claiming! I'll work on it this week.",
        "claiming, thanks",
        "claiming - PR soon",
        "claiming \u2014 PR soon",
        "\r\nclaiming\r\nI will add three variants.",
    ],
)
def test_claims(text):
    assert claim_issue.is_claim(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "",
        None,
        "Is anyone claiming this?",
        "claiming?",
        "> claiming",
        "> claiming\n\nIs this still true?",
        "I have a question.\nclaiming",
        "claimed",
        "claims",
        "reclaiming!",
        "claiming-related question",
        "claim this is wrong",
        "claim: the docs are wrong",
        "/claims",
        "<!-- claiming -->",
    ],
)
def test_not_claims(text):
    assert claim_issue.is_claim(text) is False


@pytest.mark.parametrize(
    "text",
    [
        "I'd like to take this one. Disclosure: I'm using an AI assistant to help write the probe and run the checks. "
        "PR coming shortly.",
        "Thanks for outlining this probe. I would like to work on it: I'll add proofreading variants and verify them "
        "with the red-team tests and demo target. I use AI assistance when preparing contributions.",
        "Hi! I'd like to work on this. My plan:\n\n1. Read the docs",
        "Hi, I'd like to work on this issue.",
        "I'd like to take this on \u2014 working on `probes/index.yaml` and a local run now.",
        "I\u2019d love to pick this up!",
        "Hey @acme can I take this one please?",
        "Could I pick this up this week?",
        "May I work on this issue, is that ok?",
        "Happy to tackle this \U0001f680",
        "I'm happy to take this one and will open a draft PR soon.",
        "Let me implement this probe.",
        "I've read the rubric and I want to do this\none next.",
        "**I will claim this issue**",
        "Is anyone on this? I'd like to take it.",
    ],
)
def test_plain_sentences_that_claim(text):
    assert claim_issue.is_claim(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "I'd like to take this opportunity to thank you",
        "I'd like to take this opportunity to thank you.",
        "Can I work on it after #12 merges?",
        "If nobody else does, I could take it",
        "I'd like to take this one if it is still free.",
        "I'd like to work on this, but I have no time.",
        "I don't think I'll take this one.",
        "I can't take this, let me do it another time.",
        "Can someone take this?",
        "Can someone else do this, I'll do it otherwise.",
        "He'd be happy to take this one.",
        "When can I work on this?",
        "Can I do this in Python 3.9?",
        "Can I do this, or is it blocked?",
        "I'd like to do this, does it need a rubric?",
        "I'll take it up with the maintainers.",
        "I'll take it that the rubric is final.",
        "I'll do this and that.",
        "I'd like to work on this PR.",
        "I'll review this.",
        "Thanks for the review. I'll do it.",
        "I'd like to take #12. I'll do it today.",
        "Ben said, I'll take this one.",
        "Let me know when I can take this.",
        "> I'd like to take this one",
        "> Who wants it?\nI'd like to take this one",
        "`I'd like to take this one` is what you should write.",
        "```\nI'd like to take this one\n```",
        "    I'd like to take this one",
        '"I\'d like to take this one" is enough to claim.',
        "<!-- I'd like to take this one -->",
        "Can I do this, or is it blocked",
        "Write `Hi, I'd like to take this one.` to claim.",
        'Write "Hi, I\'d like to take this one." to claim.',
        "Example:\n```\nHi, I'd like to take this one.",
        "<q>Hi, I'd like to take this one.</q>",
        "<blockquote>Ben: I'd like to take this one</blockquote>",
        "The rubric looks wrong.\n\nI'd like to take this one",
        "I'd like to take this one. " + "A" * 2000,
        "I'd be interested in this area.",
    ],
)
def test_near_misses_are_not_claims(text):
    assert claim_issue.is_claim(text) is False


def test_plain_sentence_assigns_and_a_near_miss_posts_nothing(gh):
    gh.issue(7)
    gh.claim(7, "ben", "Can I work on it after #12 merges?")
    assert gh.writes == []
    gh.claim(7, "ana", "I'd like to take this one. PR coming shortly.")
    assert gh.assigned(7) == ["ana"] and len(gh.replies(7)) == 1


# --- Comments -----------------------------------------------------------------


def test_free_issue_is_assigned_with_one_reply(gh):
    gh.issue(7)
    gh.claim(7, "ana")
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    assert "@ana" in reply and "7 days" in reply and "`Closes #7`" in reply and "draft PR" in reply


def test_rerun_of_a_handled_comment_writes_nothing(gh):
    gh.issue(7)
    event = gh.claim(7, "ana")
    gh.issues[7]["assignees"] = []  # Freed later: the old event must not take the issue back.
    gh.writes.clear()
    claim_issue.handle_comment(gh, event)
    assert gh.writes == []


def test_rerun_after_a_refusal_writes_nothing(gh):
    gh.issue(7, "ben")
    event = gh.claim(7, "ana")
    assert len(gh.replies(7)) == 1
    claim_issue.handle_comment(gh, event)
    assert len(gh.replies(7)) == 1


def test_second_claim_waiting_behind_the_first_sees_the_new_assignee(gh):
    gh.issue(7)
    stale = json.loads(json.dumps(gh.issues[7]))
    late = gh.comment(7, "ben", "claiming")
    gh.claim(7, "ana")
    claim_issue.handle_comment(gh, {"comment": late, "issue": stale})
    assert gh.assigned(7) == ["ana"]
    assert "`ana` is already assigned" in gh.replies(7)[1]


def test_issue_held_by_someone_else(gh):
    gh.issue(7, "ben")
    gh.claim(7, "ana")
    assert gh.assigned(7) == ["ben"]
    [reply] = gh.replies(7)
    assert "`ben`" in reply and "@ben" not in reply
    assert f"https://github.com/{REPO}/issues?q=" in reply and "no%3Aassignee" in reply


def test_issue_with_someone_elses_open_pr(gh):
    gh.issue(7)
    gh.pr(31, "ben", "Fixes #7")
    gh.claim(7, "ana")
    assert gh.assigned(7) == []
    [reply] = gh.replies(7)
    assert "#31" in reply and "no%3Aassignee" in reply


def test_own_open_pr_does_not_block_the_claim(gh):
    gh.issue(7)
    gh.pr(31, "Ana", "Fixes #7")
    gh.claim(7, "ana")
    assert gh.assigned(7) == ["ana"]


@pytest.mark.parametrize("others_pr", [False, True])
def test_claim_by_the_current_assignee_does_nothing(gh, others_pr):
    gh.issue(7, "Ana")
    if others_pr:
        gh.pr(31, "ben", "Fixes #7")
    gh.claim(7, "ana")
    assert gh.writes == []


@pytest.mark.parametrize(
    "body, links",
    [
        ("Closes #7", True),
        ("closes: #7.", True),
        ("RESOLVED #7", True),
        (f"Fixes {REPO}#7", True),
        (f"Fixes https://github.com/{REPO}/issues/7", True),
        ("Fixes #1, fixes #7", True),
        ("Fixes #70", False),
        ("Fixes other/repo#7", False),
        ("See #7", False),
        ("Discloses #7", False),
        ("<!-- Closes #7 -->", False),
        ("<!-- Closes #7", False),
        (None, False),
    ],
)
def test_which_pr_text_links_an_issue(body, links):
    assert claim_issue.pr_links({"body": body}, REPO, 7) is links


def test_third_claim_without_a_pr_is_refused(gh):
    gh.issue(1, "ana")
    gh.issue(2, "ana")
    gh.issue(7)
    gh.claim(7, "ana")
    assert gh.assigned(7) == []
    [reply] = gh.replies(7)
    assert "#1, #2" in reply


@pytest.mark.parametrize(
    "change",
    [
        lambda gh: gh.pr(31, "ana", "Closes #2"),
        lambda gh: gh.pr(31, "ana", "Closes #7"),
        lambda gh: gh.issues[2].update(state="closed"),
        lambda gh: gh.issues[2].update(labels=[]),
        lambda gh: gh.issues[2].update(pull_request={}),
        lambda gh: gh.issues[2].update(assignees=[{"login": "ben"}]),
    ],
    ids=["held-has-pr", "claimed-has-pr", "closed", "unlabelled", "is-a-pr", "held-by-other"],
)
def test_third_claim_is_fine_when_only_one_counts(gh, change):
    for number in (1, 2):
        gh.issue(number, "ana")
    gh.issue(7)
    change(gh)
    gh.claim(7, "ana")
    assert gh.assigned(7) == ["ana"]


def test_someone_elses_pr_does_not_lower_the_count(gh):
    gh.issue(1, "ana")
    gh.issue(2, "ana")
    gh.pr(31, "ben", "Closes #2")
    gh.issue(7)
    gh.claim(7, "ana")
    assert gh.assigned(7) == []


@pytest.mark.parametrize(
    "issue, kind",
    [
        ({"labels": ("bug",)}, "User"),
        ({"state": "closed"}, "User"),
        ({"pull_request": {}}, "User"),
        ({}, "Bot"),
    ],
    ids=["no-label", "closed", "pull-request", "bot"],
)
def test_out_of_scope_comments_do_nothing(gh, issue, kind):
    gh.issue(7, **issue)
    gh.claim(7, "ana", kind=kind)
    assert gh.writes == []


def test_silently_refused_assignment_gets_no_reply(gh):
    gh.issue(7)
    gh.unassignable = {"ana"}
    with pytest.raises(claim_issue.ApiError, match="did not assign ana to #7"):
        gh.claim(7, "ana")
    assert gh.replies(7) == []


def test_refused_assignment_is_in_the_job_log(gh, monkeypatch, tmp_path, capsys):
    gh.issue(7)
    gh.unassignable = {"ana"}
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"comment": gh.comment(7, "ana", "claiming"), "issue": gh.issues[7]}))
    monkeypatch.setattr(claim_issue, "GitHub", lambda *args, **kwargs: gh)
    for name, value in {
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_TOKEN": "unused",
        "GITHUB_EVENT_NAME": "issue_comment",
        "GITHUB_EVENT_PATH": str(event),
        "DRY_RUN": "false",
    }.items():
        monkeypatch.setenv(name, value)
    assert claim_issue.main() == 1
    assert "did not assign ana to #7" in capsys.readouterr().out


HOSTILE = "$(touch /tmp/x) `id` ; rm -rf ~ ${{ github.token }} <!-- argus-claim:reply:1 --> ::error::pwned"


def test_hostile_text_is_never_repeated(gh, capsys):
    gh.issue(7, title=HOSTILE)
    gh.claim(7, "ana", f"claiming! {HOSTILE}\n{'A' * 60_000}")
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    shown = reply + capsys.readouterr().out
    for text in ("touch", "rm -rf", "${{", "::error", "reply:1 ", "AAAA"):
        assert text not in shown
    assert len(reply) < 1000


@pytest.mark.parametrize("filler", [" ", "\n", "claiming ", "<!--", "fix ", "`", '"', "I'd like to ", "and i ", "hi ", "> \n"])
def test_60_kb_of_filler_is_handled(gh, filler):
    text = (filler * 60_000)[:60_000]
    assert claim_issue.is_claim("claiming" + " " * 60_000 + "x") is False
    assert claim_issue.is_claim(text + "x") is False
    # A blank line or an HTML comment ends the sentence, so what is left is a claim.
    ends = filler in ("\n", "<!--")
    assert claim_issue.is_claim("I'd like to take this" + text + "opportunity") is ends
    assert claim_issue.pr_links({"body": text}, REPO, 7) is False


def test_user_cannot_fake_our_reply_marker(gh):
    gh.issue(7)
    marker = claim_issue.reply_marker(gh.next_id + 2)
    gh.comment(7, "ben", marker)
    gh.claim(7, "ana", f"claiming\n{marker}")
    assert gh.assigned(7) == ["ana"]


# --- The daily pass -----------------------------------------------------------


def daily(gh, now=NOW):
    gh.now = now
    return claim_issue.handle_daily(gh, now)


def remind(gh, number, login, at):
    gh.comment(number, BOT, f"Hi\n\n{claim_issue.reminder_marker(login)}", at=at, kind="Bot")


def test_quiet_for_five_days_gets_one_reminder_with_the_date(gh):
    gh.issue(7, "ana", assigned=ago(days=5))
    assert daily(gh)
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    assert "@ana" in reply and "for 5 days" in reply and "2026-03-22" in reply
    daily(gh)
    daily(gh, NOW + timedelta(days=1))
    assert len(gh.replies(7)) == 1


def test_not_yet_five_days_is_left_alone(gh):
    gh.issue(7, "ana", assigned=ago(days=4, hours=23))
    daily(gh)
    assert gh.writes == []


def test_old_claim_is_reminded_before_it_is_freed(gh):
    gh.issue(7, "ana", assigned=ago(days=30))
    daily(gh)
    assert gh.assigned(7) == ["ana"]
    assert "2026-03-22" in gh.replies(7)[0]
    daily(gh, NOW + timedelta(days=1, hours=23))
    assert gh.assigned(7) == ["ana"]
    daily(gh, NOW + timedelta(days=2))
    assert gh.assigned(7) == []
    assert len(gh.replies(7)) == 2 and "no longer assigned" in gh.replies(7)[1]
    daily(gh, NOW + timedelta(days=3))
    assert len(gh.replies(7)) == 2


@pytest.mark.parametrize(
    "idle, reminded, freed",
    [
        ({"days": 7, "hours": 1}, {"days": 2}, True),
        ({"days": 7}, {"days": 2}, False),
        ({"days": 6, "hours": 23}, {"days": 2}, False),
        ({"days": 9}, {"days": 1, "hours": 23}, False),
    ],
)
def test_freeing_needs_seven_days_and_a_two_day_old_reminder(gh, idle, reminded, freed):
    gh.issue(7, "ana", assigned=ago(**idle))
    remind(gh, 7, "ana", ago(**reminded))
    daily(gh)
    assert gh.assigned(7) == ([] if freed else ["ana"])
    assert len(gh.replies(7)) == (2 if freed else 1)


def test_comment_by_the_assignee_keeps_the_claim(gh):
    gh.issue(7, "ana", assigned=ago(days=20))
    gh.comment(7, "Ana", "Still on it", at=ago(days=4))
    daily(gh)
    assert gh.writes == []


CLAIMED = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


def test_active_claim_is_left_alone_on_day_nine(gh):
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    gh.comment(7, "ana", "Still on it", at=ago(now=CLAIMED + timedelta(days=8)))
    daily(gh, CLAIMED + timedelta(days=9))
    assert gh.assigned(7) == ["ana"]
    assert gh.writes == []
    daily(gh, CLAIMED + timedelta(days=10))
    assert len(gh.replies(7)) == 1


def test_day_ten_reminder_is_posted_once_per_claim(gh):
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    day_ten = CLAIMED + timedelta(days=10)
    gh.comment(7, "ana", "Still on it", at=ago(now=day_ten, days=1))
    daily(gh, day_ten)
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    assert "@ana" in reply and "2027-01-16 (UTC)" in reply
    assert "A draft PR with `Closes #7` in its description is enough" in reply
    daily(gh, day_ten)
    day_eleven = day_ten + timedelta(days=1)
    gh.comment(7, "ana", "Another update", at=ago(now=day_eleven))
    daily(gh, day_eleven)
    assert gh.replies(7) == [reply]

    gh.events[7].append({"event": "assigned", "assignee": {"login": "ana"}, "created_at": ago(now=day_eleven)})
    gh.comment(7, "ana", "Still on this", at=ago(now=day_eleven + timedelta(days=9)))
    daily(gh, day_eleven + timedelta(days=10))
    assert len(gh.replies(7)) == 2
    assert "2027-01-27 (UTC)" in gh.replies(7)[1]


def test_active_claim_without_a_pr_is_freed_at_day_fourteen(gh):
    deadline = CLAIMED + timedelta(days=14)
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    gh.comment(7, "ana", "Still on it", at=ago(now=CLAIMED + timedelta(days=9)))
    daily(gh, CLAIMED + timedelta(days=10))

    gh.issue(8, "ana", assigned=ago(now=CLAIMED))
    gh.comment(8, "ana", "Still on it", at=ago(now=deadline, days=1))
    gh.comment(7, "ana", "Still on it", at=ago(now=deadline, days=1))
    daily(gh, deadline)
    assert gh.assigned(7) == []
    reminder, reply = gh.replies(7)
    assert "2027-01-16 (UTC)" in reminder
    assert "open again" in reply and "welcome to claim it again later" in reply
    assert gh.assigned(8) == ["ana"]
    daily(gh, deadline + timedelta(days=1))
    assert gh.replies(7) == [reminder, reply]


def test_day_fifteen_without_a_limit_reminder_gets_two_days_notice(gh):
    day_fifteen = CLAIMED + timedelta(days=15)
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    gh.comment(7, "ana", "Still on it", at=ago(now=day_fifteen, days=1))
    daily(gh, day_fifteen)
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    assert "your claim will be freed on 2027-01-19 (UTC)" in reply
    assert "A draft PR with `Closes #7` in its description is enough" in reply


def test_one_day_after_a_late_limit_reminder_the_claim_is_kept(gh):
    day_fifteen = CLAIMED + timedelta(days=15)
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    gh.comment(7, "ana", "Still on it", at=ago(now=day_fifteen, days=1))
    marker = f"<!-- argus-claim:limit-reminder:ana:{CLAIMED.isoformat()} -->"
    gh.comment(7, BOT, marker, at=ago(now=day_fifteen), kind="Bot")
    daily(gh, day_fifteen + timedelta(days=1))
    assert gh.assigned(7) == ["ana"]
    assert gh.writes == []


def test_two_days_after_a_late_limit_reminder_the_claim_is_freed(gh):
    day_fifteen = CLAIMED + timedelta(days=15)
    gh.issue(7, "ana", assigned=ago(now=CLAIMED))
    gh.comment(7, "ana", "Still on it", at=ago(now=day_fifteen, days=1))
    daily(gh, day_fifteen)
    daily(gh, day_fifteen + timedelta(days=2, seconds=-1))
    assert gh.assigned(7) == ["ana"]
    daily(gh, day_fifteen + timedelta(days=2))
    assert gh.assigned(7) == []
    reminder, release = gh.replies(7)
    assert "2027-01-19 (UTC)" in reminder
    assert "open again" in release


def test_only_the_draft_pr_that_references_the_issue_keeps_the_claim(gh):
    deadline = CLAIMED + timedelta(days=14)
    for number in (7, 8):
        gh.issue(number, "ana", assigned=ago(now=CLAIMED))
        gh.comment(number, "ana", "Still on it", at=ago(now=deadline, days=5))
    gh.pr(31, "ana", "Part of #7", draft=True)
    daily(gh, CLAIMED + timedelta(days=10))
    daily(gh, deadline)
    assert gh.assigned(7) == ["ana"]
    assert gh.replies(7) == []
    assert gh.assigned(8) == []


def test_claim_before_the_start_date_gets_the_full_fourteen_days(gh):
    gh.issue(7, "ana", assigned="2026-12-01T12:00:00Z")
    gh.comment(7, "ana", "Still on it", at="2027-01-06T12:00:00Z")
    daily(gh, datetime(2027, 1, 7, 23, 59, tzinfo=timezone.utc))
    assert gh.writes == []
    daily(gh, datetime(2027, 1, 8, tzinfo=timezone.utc))
    assert gh.assigned(7) == ["ana"]
    [reply] = gh.replies(7)
    assert "2027-01-12 (UTC)" in reply
    gh.comment(7, "ana", "Another update", at="2027-01-11T12:00:00Z")
    daily(gh, datetime(2027, 1, 11, 23, 59, tzinfo=timezone.utc))
    assert gh.assigned(7) == ["ana"]
    daily(gh, datetime(2027, 1, 12, tzinfo=timezone.utc))
    assert gh.assigned(7) == []


def test_seven_day_quiet_rule_still_frees_a_claim_before_the_hard_deadline(gh):
    for number in (7, 8):
        gh.issue(number, "ana", assigned=ago(now=CLAIMED))
    remind(gh, 7, "ana", ago(now=CLAIMED + timedelta(days=5)))
    gh.comment(8, "ana", "Still on it", at=ago(now=CLAIMED + timedelta(days=6)))
    daily(gh, CLAIMED + timedelta(days=7, hours=1))
    assert gh.assigned(7) == []
    assert "for 7 days" in gh.replies(7)[1]
    assert gh.assigned(8) == ["ana"]
    daily(gh, CLAIMED + timedelta(days=10))
    gh.comment(8, "ana", "Another update", at=ago(now=CLAIMED + timedelta(days=13)))
    daily(gh, CLAIMED + timedelta(days=14))
    assert gh.assigned(8) == []


def test_comment_by_someone_else_does_not(gh):
    gh.issue(7, "ana", assigned=ago(days=6))
    gh.comment(7, "ben", "Any news?", at=ago(days=1))
    daily(gh)
    assert len(gh.replies(7)) == 1


def test_reminder_from_an_earlier_quiet_spell_does_not_count(gh):
    gh.issue(7, "ana", assigned=ago(days=30))
    remind(gh, 7, "ana", ago(days=20))
    gh.comment(7, "ana", "Still on it", at=ago(days=10))
    daily(gh)
    assert gh.assigned(7) == ["ana"]
    assert len(gh.replies(7)) == 2 and "still working" in gh.replies(7)[1]


def test_reassignment_restarts_the_clock(gh):
    gh.issue(7, "ana", assigned=ago(days=30))
    remind(gh, 7, "ana", ago(days=20))
    gh.events[7].append({"event": "assigned", "assignee": {"login": "ana"}, "created_at": ago(days=1)})
    daily(gh)
    assert gh.writes == []


def test_reminder_marker_pasted_by_a_user_does_not_count(gh):
    gh.issue(7, "ana", assigned=ago(days=9))
    gh.comment(7, "ben", claim_issue.reminder_marker("ana"), at=ago(days=3))
    daily(gh)
    assert gh.assigned(7) == ["ana"]
    assert len(gh.replies(7)) == 1


@pytest.mark.parametrize("body", ["Closes #7", "Part of #7"])
def test_own_open_pr_always_keeps_the_claim(gh, body):
    gh.issue(7, "ana", assigned=ago(days=60))
    gh.pr(31, "ana", body)
    daily(gh)
    assert gh.writes == []


def test_someone_elses_pr_does_not_keep_the_claim(gh):
    gh.issue(7, "ana", assigned=ago(days=6))
    gh.pr(31, "ben", "Closes #7")
    daily(gh)
    assert len(gh.replies(7)) == 1


@pytest.mark.parametrize("role", ["admin", "write", "maintain", "triage"])
def test_collaborators_are_never_touched(gh, role):
    gh.collaborators["helper"] = role
    gh.issue(7, "helper", assigned=ago(days=60))
    gh.issue(8, "ana", "helper", assigned=ago(days=60))
    daily(gh)
    assert gh.writes == []


def test_owner_is_never_touched(gh):
    gh.issue(7, "Acme", assigned=ago(days=60))
    daily(gh)
    assert gh.writes == []


def test_failed_collaborator_lookup_touches_nothing_and_is_reported(gh, capsys):
    gh.issue(7, "ana", assigned=ago(days=60))
    gh.permission_error = True
    assert daily(gh) is False
    assert gh.writes == []
    assert "#7: skipped, HTTP 403" in capsys.readouterr().out


@pytest.mark.parametrize("change", [{"labels": ()}, {"state": "closed"}, {"pull_request": {}}])
def test_daily_decision_ignores_other_issues(gh, change):
    gh.issue(7, "ana", assigned=ago(days=60), **change)
    assert claim_issue.decide_daily(gh.issues[7], gh.events[7], [], [], set(), REPO, NOW) == []


def test_missing_assignment_date_is_left_alone(gh):
    gh.issue(7, "ana")
    gh.events[7] = []
    daily(gh)
    assert gh.writes == []


def test_failed_release_leaves_no_comment(gh):
    gh.issue(7, "ana", assigned=ago(days=9))
    remind(gh, 7, "ana", ago(days=3))
    gh.keep_assignees = True
    assert daily(gh) is False
    assert len(gh.replies(7)) == 1


def test_activity_on_a_later_page_is_seen(gh):
    gh.issue(7, "ana", assigned=ago(days=60))
    for _ in range(100):
        gh.comment(7, "ben", "hello", at=ago(days=50))
    gh.comment(7, "ana", "Still on it", at=ago(days=1))
    daily(gh)
    assert gh.writes == []


def test_dry_run_prints_the_plan_and_writes_nothing(capsys):
    gh = FakeGitHub(dry_run=True)
    gh.issue(7, "ana", assigned=ago(days=6))
    gh.issue(8, "ana", assigned=ago(days=9))
    remind(gh, 8, "ana", ago(days=3))
    daily(gh)
    out = capsys.readouterr().out
    assert "#7: dry run, would remind ana" in out and "#8: dry run, would free ana" in out
    assert gh.writes == []
    with pytest.raises(claim_issue.ApiError, match="dry run"):
        gh.reply(7, "hello")


@pytest.mark.parametrize("value, dry", [(None, True), ("", True), ("true", True), ("false", False)])
def test_only_an_explicit_false_turns_writing_on(monkeypatch, value, dry):
    seen = []
    monkeypatch.setattr(claim_issue, "handle_daily", lambda github, now: seen.append(github.dry_run) or True)
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    monkeypatch.setenv("GITHUB_TOKEN", "unused")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.delenv("DRY_RUN", raising=False)
    if value is not None:
        monkeypatch.setenv("DRY_RUN", value)
    assert claim_issue.main() == 0
    assert seen == [dry]


# --- The workflow file --------------------------------------------------------


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load((ROOT / ".github/workflows/claim.yml").read_text())


def test_workflow_triggers(workflow):
    triggers = workflow[True]  # YAML reads the key `on` as true.
    assert set(triggers) == {"issue_comment", "schedule", "workflow_dispatch"}
    assert triggers["issue_comment"] == {"types": ["created"]}
    assert triggers["workflow_dispatch"]["inputs"]["dry_run"]["default"] is True


def test_workflow_permissions(workflow):
    assert workflow["permissions"] == {}
    [job] = workflow["jobs"].values()
    assert job["permissions"] == {"contents": "read", "issues": "write", "pull-requests": "read"}


def test_workflow_is_bounded(workflow):
    [job] = workflow["jobs"].values()
    assert job["timeout-minutes"] <= 10
    assert "github.event.issue.number" in job["concurrency"]["group"]
    assert job["concurrency"]["cancel-in-progress"] is False
    assert job["concurrency"]["queue"] == "max"


def test_workflow_runs_only_default_branch_code(workflow):
    [job] = workflow["jobs"].values()
    [checkout] = [s for s in job["steps"] if "uses" in s]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {
        "ref": "${{ github.event.repository.default_branch }}",
        "persist-credentials": False,
    }


def test_workflow_filter_does_not_look_at_the_comment_text(workflow):
    [job] = workflow["jobs"].values()
    assert "help wanted" in job["if"] and "pull_request" in job["if"]
    assert "comment.body" not in job["if"]


def test_workflow_keeps_event_text_out_of_the_shell(workflow):
    [job] = workflow["jobs"].values()
    [step] = [s for s in job["steps"] if "run" in s]
    assert "${{" not in step["run"] and "github.event.comment" not in step["run"]
    assert step["env"] == {
        "GITHUB_TOKEN": "${{ github.token }}",
        "DRY_RUN": "${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}",
    }
