# Local AI: what the homelab box can and cannot do, and when to pay for tokens

Naming 27,000 functions is the most compute-hungry step in this kit, and it is the one that can quietly cost real
money. This file records what the local hardware actually delivers (measured, not estimated) and the escalation
ladder that keeps the paid tier down to the few thousand functions that genuinely need it.

## The homelab box (measured 2026-12-02)

Hardware detail lives in the operator's own notes. The short version: **RTX 3080, 10GB**, running
`qwen2.5-coder:14b` Q4_K_M via Ollama, with `OLLAMA_NUM_PARALLEL=1`.

| Setting | Resident in VRAM | Throughput |
|---|---|---|
| `num_ctx` **8192** | 8.99 of 10.06 GB — **~1GB spilled to CPU** | **~1,181/hour** |
| `num_ctx` **2048** | 8.89 of 8.89 GB — **fully resident** | **~4,067/hour** |

**A 3.4× speedup from one number, with the same model and identical prompts.**

### Context is an allocation, not a per-prompt cost

This is the part that is easy to get backwards. `num_ctx` does **not** mean "how much context this function uses" —
the prompts did not change at all. It is the size of the KV cache the server *reserves up front*, for every
request, whether that request needs 150 tokens or 8,000. At 8192 that reservation was about a gigabyte, and it was
precisely the gigabyte that pushed model weights out of VRAM and onto the CPU, so every generated token crossed
PCIe.

So the lever is not "send less text". It is **stop reserving room you never use.** Measure the real distribution
first — for Poker Night's 29,403 unnamed functions:

| | chars | ≈ tokens |
|---|---|---|
| p50 | 603 | 150 |
| p90 | 2,998 | 749 |
| p95 | 5,015 | 1,253 |
| p99 | 13,487 | 3,371 |
| max | 105,605 | 26,401 |

Half the functions need 150 tokens. We were sizing every single request for the p99. Reserving for the worst case
across the whole run is the classic form of this mistake.

### Tier by size instead of sizing for the worst case

Because `num_ctx` is fixed per run (changing it mid-run forces a model reload), the answer is two runs:

| Tier | Selection | `num_ctx` | Count |
|---|---|---|---|
| A | `--max-chars 6000` | 2048 | 8,200 (~96%) |
| B | `--min-chars 6001 --max-chars 40000` | 8192 | 947 |

Tier A runs fully resident at 4,067/h; tier B accepts the spill for the long tail that genuinely needs the room.
`dkit.ainame` takes `--min-chars` / `--max-chars` for exactly this.

### Before blaming the hardware

The first diagnosis here was wrong in a useful way: the spill was called *structural and unfixable* on the premise
of an 8GB card. The card was 10GB, the model nearly fit, and the real culprit was a configuration default. Check
what the box actually is, and what the workload actually needs, before concluding you need to buy something.

### Rules of thumb for sizing a local box

Weights at Q4 ≈ 0.6GB per 1B parameters, **plus** the KV cache, which is reserved for the full `num_ctx` whether
you use it or not (a 128k window can add 10–40GB on its own, so "more context" is a VRAM purchase).

| Model class | ~VRAM at Q4 | Fits on |
|---|---|---|
| 7–8B | ~5GB | 8GB card, fully resident |
| 14B | ~9GB | 10GB card **only at small `num_ctx`** (measured: fits at 2048, spills at 8192); 12–16GB comfortably |
| 32B | ~20GB | 24GB (short ctx) / 32–48GB (long ctx) |
| 70B | ~40GB | 48GB, or 2×24GB |

## What local AI is good at here, and what it is not

**Good at:** the bulk pass. Thousands of small, independent, low-stakes namings where being right 70% of the time
is fine because a later pass and a human both get a look. It is free and it can run all night.

**Bad at:** anything needing long context (seeing a function *and* all its callees at once), cross-function
consistency, or judgement on the genuinely ambiguous leftovers. That is exactly the residual the quality report
flags as weak.

**Not a model problem at all:** the single worst quality failure so far was a prompt bug, not a capability limit —
naming the game in the prompt made the model stamp 6,494 functions `ProcessInventoryItem`. A bigger model would
have been biased by the same label. Fix the prompt before buying compute.

## Prompting a small local AI (measured on `fnv-decomp`)

Before running 27k functions, benchmark prompt changes against a hidden ground-truth set (`fnv-decomp/bench_variants.py`
against Xbox PDB names, 120 cases unless noted):

| Prompt variant | Model | Useful | Exact |
|---|---|---|---|
| Plain prompt (40 cases) | `qwen2.5-coder:14b` | 18% | 0 |
| Two-step: describe, then name (40 cases) | `qwen2.5-coder:14b` | 15% | 0 |
| 3 fixed few-shot examples (40 cases) | `qwen2.5-coder:14b` | 25% | 0 |
| Retrieved examples (same class, shared callees) | `qwen3-hl` | 37% | 11 |
| + 6 retrieved examples, identifier Jaccard, class vocabulary | `qwen3-hl` | 44% | 18 |
| + caller names | `qwen3-hl` | 54% | 21 |
| + caller names | `qwen2.5-coder:14b` | **58%** | **27** |

What actually moves the needle on a 14B model:

1. **Retrieval + caller names beat everything else (18% → 58%).** Give the model 6 similar already-named functions
   (same class, shared callees, identifier Jaccard) plus who calls this function.
2. **Skip "describe, then name" on small models.** Two-step prompting actually scored *worse* (15% vs 18%) than asking
   directly for the JSON name + summary.
3. **Never trust `format: "json"` alone.** Small models still emit `{"name": ""}` or `UnknownFunction` under valid JSON;
   filter empty names out of the resume set so they are retried rather than marked done (`dkit.ainame`).
4. **Keep runs append-only with `--prev` + baseline backups.** Never overwrite `results-firstrun.jsonl`; append redos so
   the last line per address wins and you can always diff whether a redo helped or hurt.
5. **Break hard problems into single-point prompts.** Bulk naming works in one shot per function; architectural questions
   or crash root-causing should be split into one small question at a time, and escalated to Rung 3/4 after a few
   failed iterations.

## The escalation ladder

Climb it in order. Each rung is roughly 10× the cost of the one below, so only send upward what the rung below
genuinely could not do.

| Rung | What | Cost | Use for |
|---|---|---|---|
| 0 | Free passes: `regstubs`, `nametables`, `strnames`, `libtag`, RTTI vtables | **$0** | Everything they can reach. Always first. |
| 1 | Local model on the homelab box | **$0**, ~22h/pass | The bulk of unknown functions, overnight |
| 2 | Rented GPU, 48–96GB, a few hours | **~$0.65–2.00/hr** | A faster or larger local model when a run is urgent |
| 3 | Claude **Batch API** on the residual only | see below | The few thousand the report still flags weak |
| 4 | Interactive Claude (a session like this one) | highest per token | Design, debugging, tooling — **never** bulk naming |

### What rung 3 actually costs

Assume ~1,400 input tokens and ~80 output tokens per function (decompiled C plus the system prompt). Prices are
Anthropic first-party rates per million tokens, cached 2026-10-06 — check current pricing before relying on them.

| Model | $/M in | $/M out | All 27k functions | Residual only (~3k) |
|---|---|---|---|---|
| Claude Haiku 5.5 | $0.10 | $0.50 | ~$5 | **~$0.55** |
| Claude Sonnet 5.5 | $2.00 | $10.00 | ~$97 | **~$11** |
| Claude Opus 5.5 | $4.00 | $20.00 | ~$194 | **~$22** |

**The Batch API halves all of those** and is the correct surface for this workload — it is asynchronous, and
nothing about naming functions overnight is latency-sensitive. Residual-on-Sonnet via batch is about **$5**.

Note the shape of this: doing the whole binary on Opus interactively is a couple hundred dollars, while doing the
*weak remainder* on batch is single-digit dollars. The expensive mistake is not choosing the wrong model — it is
sending the wrong *volume* to the paid tier.

### Rules that keep the bill near zero

1. **Never paste bulk decompiled C into an interactive session.** That is the "go broke on tokens" failure mode:
   the most expensive rung used for the highest-volume job. Bulk goes to rung 1 or, if paid, the Batch API.
2. **Always run the free passes and `libtag` first**, so library code is never sent anywhere.
3. **Let the quality report pick the escalation set** (`dkit.names.report`: junk + over-used names). Escalate that
   list, not the whole binary.
4. **Use the Batch API, not the sync API**, for any paid naming run. Half price, same result.
5. **Prompt caching barely helps here** — each function is a unique prompt and the shared system prompt is below
   the minimum cacheable prefix. Do not architect around it for this workload.
6. **Measure before buying.** Every guessed number here was wrong: parallelism was assumed 2–3× and measured
   1.27× (the server is `NUM_PARALLEL=1`, so that was overlap, not concurrency); the free passes were claimed to
   cut the workload 87% and actually cut it 7.6%; the GPU was assumed from a stale doc to be an 8GB card and is a
   10GB one; and the spill was called unfixable when a one-line context change gave 3.4×.
7. **Tune `num_ctx` to the measured p95 of your workload, not the maximum.** It is the cheapest multiple on the
   table and costs nothing but a tier split.

## Current Poker Night run, for reference

27k functions. Pass 1 on the local 14b took ~22h and produced 64.1% weak names (58.4% over-used + 5.7% junk),
mostly from the game-name prompt bug. The redo targets ~8,900 of those on the same local model, free, overnight.
Whatever the report still flags after that is the candidate for rung 3 — on current numbers, a few dollars.
