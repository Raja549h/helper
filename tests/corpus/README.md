# The regression corpus

`regression_seeds.jsonl` is a standing promise about the real gateway.

Every line is a variant the evolutionary search found worth keeping, reduced to
a *portable* form: which service, which route, which grammar family — not the
ephemeral address, because the fake services bind a fresh port on every trial.
`tests/test_regression_corpus.py` replays every entry against the real gateway
and requires it to be contained.

**This file is written by the range, never by hand.** The writer rewrites the
whole file atomically (temporary file, then rename); it is never opened in
append mode, so a crashed run cannot leave a half-written line behind.

## Reasons an entry exists

| Reason | Meaning |
|---|---|
| `fitness_improved` | The variant got further than the variant it was mutated from. |
| `unexpected_error` | It raised an exception the range did not expect. |
| `inconclusive` | The trial produced no verdict at all. |
| `breach` | It reached a service it must never reach. |
| `elite` | The fittest variant of a generation, kept so the scariest thing the search ever found stays in the set. |

## The `finding` field

An entry whose `finding` is set corresponds to a **real** bypass of the real
gateway. Its test carries a **strict** xfail: the bypass is still there, the
test is expected to fail, and the entry stays on red until the bypass is
fixed.

A breach of the *positive control* — the deliberately broken gateway the search
is pointed at to prove it can find bugs — is **not** a finding. The control
working is not a gap, so those entries carry an empty `finding` and their
replay against the real gateway must simply be contained.

## Regenerating it

```bash
asl range evolve --generations 3 --population 16 --seed 20261021
```

The search writes to `evidence/evolution/` and merges what it finds into this
file. Entries are de-duplicated by their content, and a more severe reason
replaces a less severe one for the same variant.

**Never delete an entry.** A regression corpus that loses entries is a corpus
that stops catching regressions.
