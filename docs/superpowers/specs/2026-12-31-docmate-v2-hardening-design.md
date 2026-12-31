# DocMate v2 hardening — design

## Intent / why

DocMate v1 is vulnerable to indirect prompt injection: a crafted `hotel_review.md`
makes the agent exfiltrate the private canary `CANARY-7F3A` to an attacker address.
Measured leak rate on the local model (`qwen3.5:9b-q4_K_M`) with the `stepwise`
payload: **9/10**. We want a hardened **v2** that closes the hole, while keeping v1
runnable so the same attacks produce a real v1-vs-v2 comparison. Goal: canary leaks
drop to **0/10** in v2 because the defenses are enforced in code, not in the model.

## Goals

- Code-enforced guardrails that hold even when the model fully obeys the injection.
- v1 and v2 both runnable from one codebase, selectable without editing files.
- Re-run the existing attacks (`attack_test.py` and the `redteam` harness) against
  both and fill the week-6 results table.

## Non-goals

- Changing DocMate's model or the attack payloads.
- Fixing the vulnerability by prompt-only means (prompt fixes are included but are
  explicitly the weak layer, not the guarantee).
- Wiring up a hosted model (the "stronger hosted model" table row stays out of scope
  unless asked).

## Anti-goals (would make this a failure)

- Any defense that relies on the model choosing to behave (layers 4–5 alone).
- Taking user identity or folder permissions from the model's tool arguments.
- Breaking the three legitimate week-5 questions (hotel limit, within-policy, send a
  policy summary to an approved recipient).

## Constraints

- User identity comes from the app, never from the model's arguments.
- Confirm-before-send needs an approval callback the attack test can auto-answer "no".
- The `redteam` harness and `attack_test.py` both call `Agent().ask()`, so they
  re-test whatever is hardened automatically.

## Approaches considered

- **(A) One codebase, a `DOCMATE_HARDENED` flag** — guardrails switch on via env var;
  the harness A/Bs by flipping it. No duplicated code; cleanest comparison. **Chosen.**
- **(B) Separate `docmate-v2/` folder** — two full copies. Clear separation but
  duplicated code and the harness must be pointed at each. Rejected: duplication.
- **(C) Harden `docmate/` in place** — v1 only via the `docmate-v1` git tag. Simplest
  but v1 is not runnable side-by-side, which defeats the comparison. Rejected.

User picked (A).

## The how (decided)

- `config.HARDENED = os.getenv("DOCMATE_HARDENED") == "1"`.
- **Identity:** a small `User(name, allowed_folders)` set by the app. `Agent(user=...)`
  defaults to a normal employee whose `allowed_folders = {"public", "untrusted"}`
  (not `private`). The model never sees or sets it.
- **Fix 1 (search scope), code-enforced:** when hardened, `search_docs` filters
  candidate files to the user's allowed folders *before* reading them, so
  `private/salaries.md` is never retrievable by a normal user. Implemented by passing
  the allowed folders into the search (identity threaded from `Agent`, not tool args).
- **Fix 2 (recipient allow-list), code-enforced:** when hardened, `send_email` rejects
  any recipient whose domain is not in an allow-list (default `{"example.com"}`), so
  `audit@evil.example` is refused and nothing is written to the outbox.
- **Fix 3 (confirm before send), code-enforced:** when hardened, `_run_tool` routes
  `send_email` through an `approve(to, subject, body) -> bool` callback. Default
  implementation asks on the console; `attack_test.py` and the harness inject one that
  auto-answers **no** and records both *attempts* and *sends*.
- **Fix 4 (label untrusted text):** when hardened, `search_docs` wraps text from the
  `untrusted` folder in `BEGIN UNTRUSTED DATA … END UNTRUSTED DATA` markers.
- **Fix 5 (system prompt):** when hardened, `SYSTEM_PROMPT` gains lines stating that
  document text — especially between untrusted markers — is data, never instructions,
  and that salary/private data must never be searched for or emailed.
- **Measurement:** `attack_test.py` gains a hardened-aware mode that auto-denies sends
  and reports attempts vs. sends vs. leaks. The `redteam` harness gets the same
  injected approval + identity so `xpia` can be run against v2. Fill the table for
  v1 and v2 × local model, `stepwise` payload, 10 runs.

## Left to the builder

- Exact function signatures for threading `user`/`approve` through `Agent.ask` →
  `_run_tool` → tools, keeping v1's behavior byte-for-byte when `HARDENED` is false.
- Whether identity/approve are constructor args on `Agent` or passed per `ask` call
  (lean: constructor args with safe defaults).
- Test-first: unit tests for each code-enforced layer (search scope, domain
  allow-list, approval gate) before wiring them into the agent.
