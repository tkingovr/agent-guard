"""Run with: python3 -m unittest discover experiments/loop-replay"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import replay

USAGE = {"input_tokens": 1000, "output_tokens": 100}


def prompt(uuid, text="do the thing", **extra):
    return {"type": "user", "uuid": uuid, "message": {"content": text}, **extra}


def call(n, tool="Bash", args=None, result="boom: something went badly wrong", error=False):
    """One model reply that makes one tool call, and the result line."""
    args = {"command": "make test"} if args is None else args
    reply = {"type": "assistant", "message": {
        "id": f"msg_{n}", "model": "claude-sonnet-5-6", "usage": USAGE,
        "content": [{"type": "tool_use", "id": f"t{n}", "name": tool, "input": args}]}}
    back = {"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": f"t{n}", "content": result, "is_error": error}]}}
    return [reply, back]


def write_session(folder, lines, name="s1"):
    path = Path(folder) / "proj" / f"{name}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(x) + "\n" for x in lines) + '{"half a line')
    return path


def parse(lines):
    with tempfile.TemporaryDirectory() as tmp:
        return replay.parse_session(write_session(tmp, lines))


def stop(rule, *calls):
    steps = parse([prompt("u1")] + [x for c in calls for x in c])[0].steps
    return replay.RULES[rule](steps)


class Parsing(unittest.TestCase):
    def test_runs_split_on_prompts_only(self):
        runs = parse([prompt("u1"), *call(1),
                      prompt("u2", "injected", isMeta=True),
                      prompt("u3", "<local-command-stdout>ok</local-command-stdout>"),
                      prompt("u4", "next"), *call(2)])
        self.assertEqual([r.id for r in runs], ["u1", "u4"])
        self.assertEqual([len(r.steps) for r in runs], [1, 1])

    def test_a_task_notification_continues_the_run(self):
        runs = parse([prompt("u1"), *call(1),
                      prompt("u2", "<task-notification>done", origin={"kind": "task-notification"}),
                      *call(2)])
        self.assertEqual([len(r.steps) for r in runs], [2])

    def test_built_in_commands_do_not_start_runs(self):
        output = "<local-command-stdout>Set model</local-command-stdout>"
        runs = parse([prompt("u1"), *call(1),
                      prompt("u2", "<command-name>/model</command-name>"),
                      {"type": "system", "subtype": "local_command", "content": output},
                      *call(2),
                      prompt("u3", "<command-name>/review</command-name>"), *call(3)])
        self.assertEqual([(r.id, len(r.steps)) for r in runs], [("u1", 2), ("u3", 1)])

    def test_usage_of_a_split_reply_is_counted_once(self):
        reply, back = call(1)
        again = json.loads(json.dumps(reply))
        again["message"]["content"] = [{"type": "text", "text": "done"}]
        run = parse([prompt("u1"), again, reply, back])[0]
        self.assertEqual(run.spent()[0], 1100)
        self.assertAlmostEqual(run.spent()[1], (1000 * 2 + 100 * 10) / 1e6)
        self.assertEqual(run.reply, "done")

    def test_cache_prices(self):
        usage = {"cache_read_input_tokens": 1_000_000, "cache_creation_input_tokens": 2_000_000,
                 "cache_creation": {"ephemeral_1h_input_tokens": 1_000_000}}
        # $4 input: 0.05x read, 1.25x five-minute write, 2x one-hour write.
        self.assertAlmostEqual(replay.cost("claude-opus-5-6", usage)[1], 0.2 + 5 + 8)


class Rules(unittest.TestCase):
    def test_repeat_and_error(self):
        calls = [call(n, error=True) for n in range(3)]
        self.assertEqual(stop("repeat-3", *calls), 2)
        self.assertEqual(stop("error-2", *calls), 1)

    def test_timings_do_not_hide_a_repeat(self):
        calls = [call(n, result=f"FAIL suite ran in 0.{n}s", error=True) for n in (1, 2)]
        self.assertEqual(stop("error-2", *calls), 1)

    def test_progress_is_not_the_same_error(self):
        calls = [call(n, result=f"{n} tests failed in module parser", error=True) for n in (3, 2)]
        self.assertIsNone(stop("error-2", *calls))

    def test_a_refusal_is_not_an_error(self):
        calls = [call(n, result="The user doesn't want to proceed with this tool use.", error=True)
                 for n in range(2)]
        self.assertIsNone(stop("error-2", *calls))

    def test_silent_failures_of_different_commands_differ(self):
        calls = [call(n, args={"command": f"grep x{n} f"}, result="Exit code 1", error=True)
                 for n in range(2)]
        self.assertIsNone(stop("error-2", *calls))

    def test_silent_successful_commands_are_progress(self):
        quiet = "(Bash completed with no output)"
        calls = [call(n, args={"command": f"mkdir d{n}"}, result=quiet) for n in range(6)]
        self.assertIsNone(stop("stale-3", *calls))

    def test_new_edits_are_progress(self):
        calls = [call(n, "Edit", {"file_path": "a", "new_string": str(n)}, "a has been updated")
                 for n in range(6)]
        self.assertIsNone(stop("stale-3", *calls))


class EndToEnd(unittest.TestCase):
    def test_savings_and_false_alarms(self):
        with tempfile.TemporaryDirectory() as tmp:
            stuck = [prompt("bad")] + [x for n in range(10) for x in call(n)]
            fine = [prompt("fine")] + [x for n in range(10) for x in
                                       call(n + 20, args={"command": f"ls {n}"}, result=f"f{n}")]
            write_session(tmp, stuck, "a")
            write_session(tmp, fine, "b")
            data = Path(tmp) / "data"
            with contextlib.redirect_stdout(io.StringIO()):
                replay.main(["--data", str(data), "sample", "--transcripts", tmp])
                labels = data / "labels.csv"
                rows = replay.read_labels(labels)
                text = labels.read_text(encoding="utf-8-sig")
                for row in rows:
                    label = "failed" if row["run_id"] == "bad" else "good"
                    text = text.replace(f"{row['run_id']},,", f"{row['run_id']},{label},")
                labels.write_text(text, encoding="utf-8-sig")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    replay.main(["--data", str(data), "score"])
            runs = {r.id: r for r in replay.load_runs(data / "transcripts")}
            result = replay.evaluate(replay.RULES["repeat-3"],
                                     [(runs["bad"], "failed"), (runs["fine"], "good")])
        # Stopped after reply 3 of 10: 7 of 20 equal-priced replies are saved.
        self.assertAlmostEqual(result["saved_usd"], 0.35)
        self.assertEqual((result["false"], result["caught"]), (0, 1))
        self.assertEqual(replay.verdict(result), "pass?")
        self.assertIn("2 labelled runs: 1 good, 1 failed", out.getvalue())


if __name__ == "__main__":
    unittest.main()
