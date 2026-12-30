# Dark Factory — Nusantara Works

**Docs:** [FAQ](FAQ.md) · [AGENTS.md](AGENTS.md) · [CHANGELOG](CHANGELOG.md)


Entry for the Dark Factory Hackathon (Starfield Labs + BAND): a three-seat
agent factory that plans, implements, and independently checks its own work in
a BAND room, and the service that factory produced.

Team: AKAS (solo human coordinator). Track: Exposure.

## How to read this repository

- `FACTORY.md` — the factory: seats, design choices, costs, failure handling.
- `mandates/` — one generic mandate per seat (planner, builder, checker).
- `room.json` — the BAND room log, downloaded unchanged after the run.
- `usage.json` — model usage reported by the seats.
- `stage-1/` … `stage-4/` — one complete, buildable service per completed
  stage; each folder carries its own `Dockerfile` and `RUN.md`.

The code under `stage-*/` was written by the seats in the room, not by hand;
the room log and commit history show the handoffs that produced it.

**Docs:** [Development guide](docs/DEVELOPMENT.md)

**Docs:** [Troubleshooting](docs/TROUBLESHOOTING.md)
