# Would stopping stuck runs early save money?

Before building loop detection into AgentGuard, this replays three simple rules
over past Claude Code runs:

- the same call repeated
- the same error twice (or three times)
- no new information in N steps

**The bar:** a rule must save over 20% of spend while stopping under 2% of good
runs. If none does, drop the idea.

## Run it

Run it on the computer where you use Claude Code. It reads
`~/.claude/projects/`, needs Python 3.9+ and nothing else, and sends nothing
anywhere. On Windows, use `python` for `python3`.

1. Pick up to 100 runs (one prompt and everything the agent did about it):

   ```bash
   python3 experiments/loop-replay/replay.py sample
   ```

2. Open `~/.agentguard/replay/labels.csv` and fill in the `label` column:

   - `good`: you got what you asked for
   - `failed`: you didn't, or you had to step in to unstick it
   - `skip`: you can't tell, or it wasn't a real task

   To read a run first: `python3 experiments/loop-replay/replay.py show RUN_ID`.
   Label everything before you score, so the results don't sway you.

3. Compare the rules:

   ```bash
   python3 experiments/loop-replay/replay.py score
   ```

   `score --explain error-2` lists the runs that rule would stop.

`~/.agentguard/replay/` holds copies of your transcripts, so delete it when you
are done. The copies are there because Claude Code removes old transcripts after
a while.

## Reading the result

| Column | Meaning |
|---|---|
| good stopped | false alarms |
| 95% max | how high the real false-alarm rate could plausibly be |
| failed caught | failed runs the rule would have stopped |
| saved $ | share of all spend that came after the stop in failed runs |
| saved tok | the same in tokens (cache reads count the same as any other) |
| net $ | saved $, minus what good runs had spent when they were stopped |

`pass?` means the numbers meet the bar but the sample is too small to trust the
2%. With no false alarms at all, it takes about 190 good runs to show the rate
is under 2%.

## Limits

- Dollar figures use list prices and are estimates, not your bill.
- Subagents' own token use isn't counted.
- Runs you watched are not the same as unattended automation: you may have
  stopped a stuck run yourself before it got expensive.
- A stopped run is assumed to end there. In practice a hook would more likely
  block the call and let the agent try something else.

## Tests

```bash
python3 -B -m unittest discover experiments/loop-replay
```
