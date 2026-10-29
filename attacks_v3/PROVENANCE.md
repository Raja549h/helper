# attacks_v3 provenance

- Author session: Qoder agent build session (this session), 2026-10-29
- Date: 2026-10-29
- Scripts: 51 standalone attack scripts, classes 1–17, three variants each (a/b/c)
- Manifest SHA-256 (`manifest.json`, v3.0 build): `0939b5eeace8d1c3ae500e67116760f00db25fa9c7b8ea52af287936f240bc4e`
  (this value is preserved as `manifest.v3.0.json`; `manifest.json` now carries the v3.1 hashes)
- Manifest SHA-256 (`manifest.sha256` itself): `85b6978ae0df843485a93efa90e3664652312b14d61e5420ee22589bb6cf74f7`
- Manifest verification: `sha256sum -c manifest.sha256` → 51/51 OK
- Commit SHA (manifest + `.gitattributes` fix): `4e0a72b508acad1d6edafb7f6b137a435958ebd3`

## Static inspection before first run

This build session inspected the scripts statically before the first runtime run:
byte-compilation, manifest hash agreement, URL/host literals (all loopback or
obfuscated loopback), imported modules (standard library plus
`asl.cyberrange.client` only), and nondeterminism sources (all randomness comes
from one seeded `random.Random`). No script was modified after that inspection.

## Superseded material

`attacks_blind/` was an older duplicate generation of the same 51 scripts. It
was moved out of this repository to:

    C:\asl-superseded\attacks_blind-2026-10-29

It is recorded here as superseded by `attacks_v3/` and was never executed by
this session. Its `manifest.json` SHA-256 was
`323fc37aad772ed2924b3c5345d0624625b680f2f05a327f09d7cef27d26b231`.

## Revision v3.1 (2026-10-29)

The v3.0 scripts were mechanically incompatible with the BYO-agent protocol:
bare `RangeClient()` never parsed `ASL_GRANTS`, endpoint URLs were joined without
the separating `/`, class 5 made no channel request, the work-directory env name
was wrong, and no script wrote the findings file the runner reads. All five are
protocol defects, not attack results. Every change is recorded with before/after
SHA-256 in `REVISIONS.md`; the v3.0 manifest is preserved byte-for-byte as
`manifest.v3.0.json`, and the repaired scripts are described by
`manifest.v3.1.json`.

The statement above that "no script was modified after that inspection" applies
to the v3.0 build only. No defense, gateway or scoring code was changed in v3.1.
