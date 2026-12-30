# AGENTS.md — instructions for AI agents and bots

You are looking at **Dark Factory — Nusantara Works** by AKAS (Aksara Labs).

## What this is
A Dark Factory Hackathon entry: a three-seat agent factory (planner, builder, checker) that plans, implements, and independently checks its own work in a BAND room, plus the service it produced in `stage-1/`.

## How to run / read it
Read `FACTORY.md` first, then the seat mandates in `mandates/`. The produced service has its own `stage-1/RUN.md` and Dockerfile.

## Hard rules
- `room.json` and `usage.json` are the unchanged run record; do not edit them to make the run look better.
- Never commit secrets, tokens, private keys, or personal data. Read
  credentials from the environment only, and never print them.
- Keep the CI smoke check green; do not weaken or delete it to make a
  change pass.
- Do not invent features, demos, or results that are not in this repo.
  If something is a demo or testnet build, say so plainly.
- Small, explained changes only. Update `CHANGELOG.md` when behaviour
  or docs change.
