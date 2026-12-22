# The Factory

Three coding-agent seats collaborate in one BAND room. A human dispatches one
task per stage and then stays out of the loop; the seats plan, implement,
hand off evidence, and independently check the result.

## Seats

| Seat | Handle | Owns |
|---|---|---|
| Factory Planner | @backburner036/factory-planner | Decomposition, sequencing, handoffs, completion reports |
| Factory Builder | @backburner036/factory-builder | Implementation, commits, run instructions |
| Factory Checker | @backburner036/factory-checker | Independent verification, accept/reject verdicts |

Each seat is a remote BAND agent connected headlessly through the BAND Python
SDK (`band-sdk` 9.3.0, `OpencodeAdapter`): one process per seat, each holding
its own agent identity, routing work by literal `@handle` mentions. All three
seats run the same harness and model — OpenCode serving `openrouter/free (routes to Nemotron 3 Ultra 550B free)` through the Kilo
AI Gateway free tier (anonymous, no key) — so the factory costs nothing to
run and any team can stand it up without provider accounts. The seats first
ran a hosted free model whose free quota ran out mid-run; the factory
recovered by switching provider and restarting the seat processes, with no
human steering of the work itself.

## Design choices

- **Generic mandates.** Each mandate describes how a seat works, never what
  the current job is. The same three mandates can be pointed at a different
  problem unchanged; the task and specification travel in the room handoffs.
- **Complete handoffs.** Every handoff pastes the full item and the
  requirements it depends on. No seat is asked to reconstruct context from
  room history, which keeps each seat's context small and auditable.
- **Independent checking.** The checker re-reads the specification, runs the
  service, and rejects with reproduction evidence. The builder never marks
  its own work done; the planner only closes a unit on checker acceptance.
- **Shared repository, small commits.** Seats commit as they go and post the
  full revision in the room, so every line of shipped code traces to a
  handoff and a verdict.
- **Headless SDK seats.** Seats run as plain processes on one Linux VM — no
  desktop app — which makes the factory scriptable, restartable, and cheap.
  Credentials live outside the repository in a mode-600 env file.

## Costs and time

Model spend: $0 (free-tier model). Wall-clock and token counts are recorded
in `usage.json` and updated as stages complete.

## How bad work is caught

The checker exercises the public surface, edge cases, error paths, restarts,
and concurrency implied by the specification, and re-checks earlier accepted
behaviour when new work lands. Rejections carry exact failing evidence back
to the builder through the room; the fix returns for re-checking. If the band
cannot proceed, the planner records the blocker and the evidence gathered as
the stage outcome instead of stalling or asking a human mid-run.
