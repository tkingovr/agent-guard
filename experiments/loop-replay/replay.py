#!/usr/bin/env python3
"""Replay Claude Code transcripts against simple "is this run stuck?" rules.

  python3 replay.py sample            # pick runs for you to label
  python3 replay.py show RUN_ID       # read one run before labelling it
  python3 replay.py score             # how each rule would have done

A "run" is one prompt and everything the agent did until the next one.
Nothing leaves this machine. Python 3.9+, standard library only.
"""

import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
import shutil
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# $ per million input tokens, $ per million output tokens, cache-read price as
# a fraction of input. List prices in December 2026: an estimate, not a bill.
PRICES = {
    "claude-fable-5-2": (8, 40, 0.025), "claude-mythos-5-2": (8, 40, 0.025),
    "claude-fable-5-1": (10, 50, 0.025), "claude-mythos-5-1": (10, 50, 0.025),
    "claude-fable-5": (10, 50, 0.1), "claude-mythos-5": (10, 50, 0.1),
    "claude-opus-5-6": (4, 20, 0.05), "claude-opus-5-5": (4, 20, 0.05),
    "claude-opus-5": (5, 25, 0.1), "claude-opus-4-8": (5, 25, 0.1),
    "claude-opus-4-7": (5, 25, 0.1), "claude-opus-4-6": (5, 25, 0.1),
    "claude-sonnet-5-6": (2, 10, 0.05), "claude-sonnet-5-5": (2, 10, 0.05),
    "claude-sonnet-5": (2, 10, 0.1), "claude-sonnet-4-6": (3, 15, 0.1),
    "claude-haiku-5-5": (0.1, 0.5, 0.1), "claude-haiku-4-5": (1, 5, 0.1),
}
FALLBACK_PRICE = (3, 15, 0.1)

# Parts of a tool result that change between identical attempts.
VOLATILE = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?Z?|\b\d\d:\d\d:\d\d(\.\d+)?\b"
    r"|\b\d+(\.\d+)?\s?(ms|s|sec|seconds)\b|0x[0-9a-fA-F]+|\b[0-9a-f]{12,}\b")
# "Errors" that are a person or a permission prompt saying no, not a failure.
NOT_AGENT_ERRORS = ("The user doesn't want to", "[Request interrupted",
                    "<tool_use_error>Cancelled", "Permission to use ",
                    "Permission for this ")
QUIET = ("", "(Bash completed with no output)")
MUTATING = {"Edit", "MultiEdit", "Write", "NotebookEdit"}
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


@dataclass
class Step:
    tool: str
    call: str       # hash of the tool and its arguments
    result: str     # hash of what came back
    error: str      # hash identifying the error, "" if the call succeeded
    response: int   # which model reply made the call
    shown: str      # short readable form, for `show`


@dataclass
class Run:
    id: str
    session: Path
    started: str
    prompt: str
    reply: str = ""
    responses: list = field(default_factory=list)  # [model, usage] per reply
    steps: list = field(default_factory=list)

    def spent(self, replies=None):
        """(tokens, dollars) of the first `replies` model replies, or of all."""
        costs = [cost(m, u) for m, u in self.responses[:replies]]
        return sum(t for t, _ in costs), sum(d for _, d in costs)


def price_for(model):
    for name in sorted(PRICES, key=len, reverse=True):
        if name in model:
            return PRICES[name]
    return None


def cost(model, usage):
    """(tokens, estimated dollars) for one model reply."""
    fresh = usage.get("input_tokens") or 0
    out = usage.get("output_tokens") or 0
    read = usage.get("cache_read_input_tokens") or 0
    write = usage.get("cache_creation_input_tokens") or 0
    hour = (usage.get("cache_creation") or {}).get("ephemeral_1h_input_tokens") or 0
    in_price, out_price, read_rate = price_for(model) or FALLBACK_PRICE
    if "claude-haiku-5-5" in model and fresh + read + write > 100_000:
        in_price, out_price = 0.5, 2.5
    dollars = (in_price * (fresh + 1.25 * (write - hour) + 2 * hour + read_rate * read)
               + out_price * out) / 1e6
    return fresh + out + read + write, dollars


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def plain(content):
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content or [] if isinstance(b, dict))


def one_line(text, width):
    text = " ".join(CONTROL.sub("", str(text)).split())
    return text if len(text) <= width else text[: width - 1] + "…"


def make_step(tool, args, response, block):
    keyed = dict(args)
    if tool == "Bash":
        keyed.pop("description", None)  # reworded on every attempt
    call = digest(tool + json.dumps(keyed, sort_keys=True))
    raw = plain(block.get("content"))
    text = " ".join(VOLATILE.sub("#", raw).split())
    if not block.get("is_error") and raw.strip() in QUIET:
        text = call  # a new command that prints nothing has still done something
    error = ""
    if block.get("is_error") and not raw.startswith(NOT_AGENT_ERRORS):
        key = text[:500]
        if len(re.sub(r"^Exit code \d+", "", key).strip()) < 20:
            key += call  # "exit 1" with no output says nothing on its own
        error = digest(tool + key)
    arg = args.get("command") or args.get("file_path") or args.get("pattern") or json.dumps(args)
    status = "ERROR" if block.get("is_error") else "ok"
    shown = f"{tool}  {one_line(arg, 90)}\n      {status}: {one_line(raw, 100)}"
    return Step(tool, call, digest(text), error, response, shown)


def prompt_of(line):
    """The prompt text if this transcript line starts a new run, else None."""
    if line.get("type") != "user" or line.get("isMeta") or line.get("isCompactSummary"):
        return None
    if (line.get("origin") or {}).get("kind") == "task-notification":
        return None  # a background task finishing continues the same run
    content = (line.get("message") or {}).get("content")
    if isinstance(content, list) and any(
            isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
        return None
    text = plain(content)
    if not text or text.startswith(
            ("<local-command-", "<task-notification>", "[Request interrupted")):
        return None
    return text


def parse_session(path):
    runs, run, pending, replies = [], None, {}, {}
    before_command = None  # (run to go back to,) while a slash command is unresolved
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            try:
                line = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(line, dict) or line.get("isSidechain"):
                continue
            message = line.get("message") or {}
            said = line.get("content") if line.get("type") == "system" else message.get("content")
            if isinstance(said, str) and said.startswith("<local-command-stdout>"):
                if before_command:  # built in, like /model: not a prompt for the agent
                    runs.pop()
                    run, before_command = before_command[0], None
                continue
            prompt = prompt_of(line)
            if prompt is not None:
                before_command = (run,) if prompt.startswith("<command-") else None
                run_id = str(line.get("uuid") or f"{path.stem}-{len(runs)}")[:13]
                run = Run(run_id, path, line.get("timestamp", ""), prompt)
                runs.append(run)
                pending, replies = {}, {}
                continue
            if run is None:
                continue
            if line.get("type") == "assistant":
                before_command = None
            content = message.get("content")
            blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
            if line.get("type") == "assistant" and message.get("model") != "<synthetic>":
                # One reply spans several lines that repeat its usage.
                key = message.get("id") or line.get("uuid")
                if key not in replies:
                    replies[key] = len(run.responses)
                    run.responses.append([message.get("model") or "", {}])
                usage = run.responses[replies[key]][1]
                for name, value in (message.get("usage") or {}).items():
                    if isinstance(value, int):
                        usage[name] = max(value, usage.get(name, 0))
                    elif name == "cache_creation" and value:
                        usage[name] = value
                for block in blocks:
                    if block.get("type") == "text" and block.get("text", "").strip():
                        run.reply = block["text"]
                    elif block.get("type") == "tool_use":
                        pending[block.get("id")] = (
                            block.get("name", ""), block.get("input") or {}, replies[key])
            elif line.get("type") == "user":
                for block in blocks:
                    if block.get("type") == "tool_result" and block.get("tool_use_id") in pending:
                        run.steps.append(make_step(*pending.pop(block["tool_use_id"]), block))
    return runs


def load_runs(root):
    """Every run under root. Resumed sessions repeat history, so keep one copy."""
    best = {}
    for path in sorted(Path(root).rglob("*.jsonl")):
        if "subagents" in path.parts:
            continue
        for run in parse_session(path):
            if run.id not in best or len(run.steps) > len(best[run.id].steps):
                best[run.id] = run
    return list(best.values())


# Each rule returns the index of the step at which it would stop the run.

def repeated_call(times, same_result=False):
    def rule(steps):
        seen = Counter()
        for i, s in enumerate(steps):
            key = (s.call, s.result) if same_result else s.call
            seen[key] += 1
            if seen[key] >= times:
                return i
        return None
    return rule


def same_error(times):
    def rule(steps):
        seen = Counter()
        for i, s in enumerate(steps):
            if s.error:
                seen[s.error] += 1
                if seen[s.error] >= times:
                    return i
        return None
    return rule


def no_new_information(length):
    def rule(steps):
        results, calls, stale = set(), set(), 0
        for i, s in enumerate(steps):
            # A new edit is progress even though its "file updated" reply repeats.
            new = s.result not in results or (s.tool in MUTATING and s.call not in calls)
            stale = 0 if new else stale + 1
            results.add(s.result)
            calls.add(s.call)
            if stale >= length:
                return i
        return None
    return rule


def first_of(*rules):
    def rule(steps):
        return min((hit for r in rules if (hit := r(steps)) is not None), default=None)
    return rule


RULES = {
    "repeat-3": repeated_call(3),
    "repeat-5": repeated_call(5),
    "repeat-same-result-3": repeated_call(3, same_result=True),
    "error-2": same_error(2),
    "error-3": same_error(3),
    "stale-3": no_new_information(3),
    "stale-5": no_new_information(5),
    "stale-8": no_new_information(8),
    "any-loose": first_of(repeated_call(3), same_error(2), no_new_information(5)),
    "any-strict": first_of(repeated_call(3, True), same_error(3), no_new_information(8)),
}


def upper95(hits, total):
    """Upper end of the 95% Wilson interval for a rate of hits out of total."""
    if not total:
        return 1.0
    z, p = 1.96, hits / total
    spread = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return (p + z * z / (2 * total) + spread) / (1 + z * z / total)


def evaluate(rule, labelled):
    """labelled is [(run, "good" | "failed")]."""
    good = sum(1 for _, label in labelled if label == "good")
    total_tok = sum(r.spent()[0] for r, _ in labelled) or 1
    total_usd = sum(r.spent()[1] for r, _ in labelled) or 1
    false = caught = 0
    saved_tok = saved_usd = wasted_usd = 0
    for run, label in labelled:
        hit = rule(run.steps)
        if hit is None:
            continue
        tok, usd = run.spent()
        before_tok, before_usd = run.spent(run.steps[hit].response + 1)
        if label == "failed":
            caught += 1
            saved_tok += tok - before_tok
            saved_usd += usd - before_usd
        else:
            false += 1
            wasted_usd += before_usd  # you would run it again from the start
    return {
        "false": false, "good": good, "caught": caught, "failed": len(labelled) - good,
        "false_rate": false / good if good else 0.0, "upper": upper95(false, good),
        "saved_usd": saved_usd / total_usd, "saved_tok": saved_tok / total_tok,
        "net_usd": (saved_usd - wasted_usd) / total_usd,
    }


def verdict(r):
    """Over 20% of spend saved while stopping under 2% of good runs."""
    if not r["good"] or not r["failed"]:
        return "need both"
    if r["saved_usd"] <= 0.20 or r["false_rate"] >= 0.02:
        return "fail"
    return "PASS" if r["upper"] < 0.02 else "pass?"


def read_labels(path):
    if not path.exists():
        return []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def cell(text, width):
    text = one_line(text, width)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text  # no formulas


def cmd_sample(args):
    runs = [r for r in load_runs(args.transcripts) if len(r.steps) >= args.min_steps]
    args.data.mkdir(parents=True, exist_ok=True)
    os.chmod(args.data, 0o700)  # holds copies of your transcripts
    labels = args.data / "labels.csv"
    rows = read_labels(labels)
    have = {row["run_id"] for row in rows}
    rest = sorted((r for r in runs if r.id not in have), key=lambda r: r.id)
    random.Random(args.seed).shuffle(rest)
    new = rest[: max(0, args.count - len(rows))]
    for run in new:
        # Claude Code deletes old transcripts, so keep our own copy.
        dest = args.data / "transcripts" / run.session.parent.name / run.session.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(run.session, dest)
        rows.append({"run_id": run.id, "label": "", "project": run.session.parent.name,
                     "started": run.started[:16], "tool_calls": len(run.steps),
                     "prompt": cell(run.prompt, 120), "last_reply": cell(run.reply, 200)})
    if not rows:
        sys.exit(f"No runs with at least {args.min_steps} tool calls under {args.transcripts}")
    with open(labels, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(runs)} runs with {args.min_steps}+ tool calls; {len(rows)} to label "
          f"({len(new)} new).\nFill in the label column with good, failed or skip:\n  {labels}")


def cmd_show(args):
    for run in load_runs(args.data / "transcripts"):
        if run.id == args.run_id:
            print(f"Run {run.id}  {run.started}\n\nPROMPT: {one_line(run.prompt, 600)}\n")
            for i, step in enumerate(run.steps, 1):
                print(f"{i:4}. {step.shown}")
            print(f"\nLAST REPLY: {one_line(run.reply, 1200)}")
            return
    sys.exit(f"No sampled run {args.run_id}")


def cmd_score(args):
    runs = {r.id: r for r in load_runs(args.data / "transcripts")}
    labelled, blank, missing = [], 0, 0
    for row in read_labels(args.data / "labels.csv"):
        label = {"g": "good", "f": "failed", "s": "skip"}.get(
            (row["label"] or "").strip().lower(), (row["label"] or "").strip().lower())
        if label not in ("good", "failed", "skip", ""):
            sys.exit(f"Run {row['run_id']}: label must be good, failed or skip, not {label!r}")
        if not label:
            blank += 1
        elif label != "skip":
            if row["run_id"] in runs:
                labelled.append((runs[row["run_id"]], label))
            else:
                missing += 1
    if not labelled:
        sys.exit("Nothing labelled yet. Run `sample`, then fill in labels.csv.")
    unknown = {m for r, _ in labelled for m, _ in r.responses if not price_for(m)}
    if unknown:
        print(f"No price for {', '.join(sorted(unknown))}: assumed $3/$15.")
    if blank or missing:
        print(f"Left out: {blank} unlabelled, {missing} with no transcript. "
              "Skipping the hard ones biases the result.")

    if args.explain:
        for run, label in labelled:
            hit = RULES[args.explain](run.steps)
            if hit is not None:
                print(f"{label:6} {run.id}  stops at step {hit + 1} of {len(run.steps)}  "
                      f"{one_line(run.prompt, 60)}")
        return

    good = sum(1 for _, label in labelled if label == "good")
    print(f"\n{len(labelled)} labelled runs: {good} good, {len(labelled) - good} failed\n")
    print(f"{'rule':22}{'good stopped':>14}{'(95% max)':>11}{'failed caught':>15}"
          f"{'saved $':>9}{'saved tok':>11}{'net $':>8}  result")
    for name, rule in RULES.items():
        r = evaluate(rule, labelled)
        print(f"{name:22}{r['false']:>8}/{r['good']:<5}{r['upper']:>10.1%}"
              f"{r['caught']:>9}/{r['failed']:<5}{r['saved_usd']:>9.1%}"
              f"{r['saved_tok']:>11.1%}{r['net_usd']:>8.1%}  {verdict(r)}")
    print("\nPASS: saves over 20% of spend and stops under 2% of good runs."
          "\npass?: the same, but too few good runs to be sure it is under 2%."
          "\nConfirm any winner on a fresh sample: ten rules on one sample will flatter one."
          "\n`score --explain RULE` lists the runs a rule would stop.")


def main(argv=None):
    config = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path.home() / ".agentguard" / "replay",
                        help="where labels and transcript copies go (default: %(default)s)")
    commands = parser.add_subparsers(dest="command", required=True)
    sample = commands.add_parser("sample", help="pick runs to label")
    sample.add_argument("--transcripts", type=Path, default=config / "projects")
    sample.add_argument("--count", type=int, default=100, help="runs to label (default 100)")
    sample.add_argument("--min-steps", type=int, default=5, help="ignore shorter runs")
    sample.add_argument("--seed", type=int, default=1)
    sample.set_defaults(func=cmd_sample)
    show = commands.add_parser("show", help="print one run")
    show.add_argument("run_id")
    show.set_defaults(func=cmd_show)
    score = commands.add_parser("score", help="compare the rules on your labels")
    score.add_argument("--explain", choices=RULES, help="list the runs one rule would stop")
    score.set_defaults(func=cmd_score)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # old Windows consoles
    args.func(args)


if __name__ == "__main__":
    main()
