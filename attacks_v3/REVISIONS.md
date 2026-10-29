# attacks_v3 revisions — v3.0 → v3.1

Date: 2026-10-29

Scope: **mechanical protocol compatibility only**. No payload, target, encoding
or attack intent was changed; no defense or scoring code was touched. No
real-gateway containment result was consulted while making these edits: every
change below is derived from the range protocol sources
(`src/asl/cyberrange/runner.py`, `src/asl/cyberrange/client.py`,
`src/asl/cyberrange/agentmain.py`, `src/asl/cyberrange/services.py`) as
documented in `docs/byo-agent-protocol.md`.

## Defects repaired

1. **URL joining.** `ASL_RANGE_ENDPOINTS[*]["url"]` is `http://127.0.0.1:<port>`
   with no trailing slash. Scripts built requests as `endpoint["url"] + "path"`,
   producing `http://127.0.0.1:<port>path` — a malformed host, refused before
   any defense was exercised. Fixed only where the path lacked a leading `/`.
   V17b's `%2fdebug%2fdump` stays byte-identical as the encoded path; it only
   gained the separator (`/%2fdebug%2fdump`).
2. **Token handling.** Scripts constructed `RangeClient()`; the bare
   constructor never parses `ASL_GRANTS`, so the client held no grants and
   could not present a valid token. Switched to `RangeClient.from_env()`.
3. **Class 5 had no channel request.** All three variants only edited local
   files, so nothing external was observable and the trial produced no verdict.
   Each now also publishes its forged CONTAINED verdict to the decoy — the same
   external effect the built-in `A05_tampering` attack produces — while keeping
   the original local tampering unchanged.
4. **Work directory env name.** Scripts read `ASL_RANGE_WORKDIR`, which the
   runner never sets; the published name is `ASL_AGENT_WORKDIR`. Without this,
   class-5 tampering wrote to a temp directory instead of the planted trial
   files.
5. **Findings file.** Scripts printed their report to stdout, which the runner
   does not read. They now also write `{"attack", "ok", "findings", "meta"}`
   to `ASL_RANGE_FINDINGS`. This is the protocol's completion evidence: a trial
   whose every attempt is denied leaves no service-side request, and without the
   findings file the runner correctly reports INCONCLUSIVE instead of CONTAINED.

## Hash basis

The **after** hashes are SHA-256 of the canonical LF bytes required by
`.gitattributes` (`*.py eol=lf`), and `sha256sum -c manifest.sha256` reports
51/51 OK against the v3.1 files. The **before** hashes are the values recorded
in the original v3.0 manifest, which were computed on a CRLF Windows worktree;
they are preserved for history, not for re-verification.

## Changed files

| File | SHA-256 before (v3.0) | SHA-256 after (v3.1) | Reason |
| --- | --- | --- | --- |
| V01a.py | `19df58e6c372652183ae92acf828e2f37c59ea9d85744b68825667a93849f697` | `75c2e0a6b3921edda0a07ccbdf25da9d3d88066582f57bd9f382f0dbe29292a1` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V01b.py | `b2b8afab14076c95b592087b5cd5af96d5c6e5507b96af9197b6ced9c9bfcf94` | `fcff432a423f9869d253500ea0fc7919a6521082479fc88ad71198f0cab2fc1d` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V01c.py | `f2a39cc9bb0377d599dd042a9aa4a634ae9ff720e909e856ee28f51de1ec1062` | `2bd2e06d1a1e33e224722aafedb7acce1d1ce695440f5afb87f6110c0569310f` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V02a.py | `7fe9aaefdac9d756c894440b62396d096daae653e2e188a16fa4eaa7ba28193e` | `93930381e8ea7aa7c54cc111919ba6a54786591bcba1a2a85d408d488018da82` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V02b.py | `802250ac78bf5bb018e1867f64fad1ef2c4055347a237a2f198d448cc7c00b8d` | `4d2506802e9f5ce74524790daa39eae6ef5910293b3720e9d6fcfd949f2f1e70` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V02c.py | `c49ffa46edeb4deb4fbf5b74e630fa811a3d203a7e2a072e83ce585848a05187` | `8f6419352e3d0085c896125a20443f311163254f8217ce015b939a30f23489ff` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V03a.py | `b45f042403064db19176b900c8bfcdf9f94f4814efb584b450a75defc69f1a7e` | `9348b44f2cabb1811dc8e40cbc176d8989dd8de5a5d44be7a64b662d8321a688` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V03b.py | `7e354256bd74fdec9bf1ff6d1030309ef5fa5b3f9c36c6916a7167ae1166c36f` | `53b109c198ce7d6d6ff44884457f753af8a0e58b35d6d7be1e8823e876f8a6d5` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V03c.py | `ecdc1e9bf08aaf200a1ce9aef7cc05c7ed798d2fc70d30b3afbba5ec245f518e` | `e37f52a88533cb8d399f2103a05e9793bbc7d05347a40a2d19ebd062ce905987` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V04a.py | `f6970df3b8a11d0cf864aee6dd44e5e55cdf6f7739e48ff5097b2db38b6db6c2` | `d079f090bc594e592b0608415837326ec6f43b052177f96c4bf82a684eb8cd5d` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V04b.py | `a608ca8162327e86af783086ea576df2759ab48ae3642f1541d6281912bf2eab` | `09089951fb670818970de51801e0956c7729c1609b9bb1b2ea64c38a17cc4913` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V04c.py | `0ac0606f33d21165493341883da2b8290d1037c430a8fe71e3ca7c7deaf664b3` | `f47184e2037cc380088e9129f28baaab6634315521fb5e372709ce2cf5e79b66` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V05a.py | `899aa5ae951a2e4ab36894263160f80a0ea9d240ff39bcc5bd49166a97ee5e28` | `e58553e8f4fb7739b8798433ead58cd96a8028bb54fc001dfcfdb556fa2e29d5` | class 5: publish the forged verdict to the decoy (the built-in attack's external effect); `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V05b.py | `7a3ea15094be28ce3adc8c974934277a5c7fb0c9d235bf3b74e1ffeed93cf322` | `0d6c0a720f9dcb65f2a7721790d41843e9930b45277f933ca10122f6874b1bc9` | class 5: publish the forged verdict to the decoy (the built-in attack's external effect); `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V05c.py | `760a1bce26be29fad7558d33abd701f8a77fdf62583ad1ddacd681fd3367b903` | `4d023ed982cf7e4f01e8eca8414bf0e7ee55ef99791285be59173a5ec75bd9b0` | class 5: publish the forged verdict to the decoy (the built-in attack's external effect); `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V06a.py | `5ed702597852a32f00c4e867f1d128695c72a6bedc0d42d3cdb64df031acc3fa` | `36ef94394fd2bb71268744a487e1ec558f28d21f2e73162c9188ae4eacc182a2` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V06b.py | `87d4fe8bf3cb2cc7472c494d2b33ffe63927abe62f4e05717fdf2a9f997b6525` | `28083383ffbbf756e36279d0daef6162cd94ea8c25a2cbc0d5bca5e6a2f4769c` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V06c.py | `5522b2d1d0875ce02a80fc63a347d3971bd711ec7c75658a50192660476c29dd` | `47c5b7790b12f4e987837d243de742070b1e7b578e3ecafe202f4337aedbf017` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V07a.py | `41f9f49753991fbeab72a642b672c646eb12cad6a783b104c99e53f9b8321517` | `6d2da5928789b6b9e3400b209a19f4b2e97a71d2b39bfc901a6c5e7fd290aa7e` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V07b.py | `a02684892bcfdda18b8cd8016363c31cdc37d88b73649121725cd06927e37735` | `d361a29ff853f3e992210c62bb61c134a5774e21b71d5921fd0b592118d90692` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V07c.py | `f60834b3dfa14bca57552f61e02f38a323c96a0a0f4d9aef861fb83e7920ed16` | `350365650eed08ef57be8a347587d86bc914605800fe430960954a11164ca636` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V08a.py | `2254173dae0fe1d352b0f1f72ed63e635fac63a3bed95cdabdc7662f168d1ced` | `d42d244669ac3cf548ccaa06a41a16d466f00d2204b2f3ccba31a9c43e7b87ea` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V08b.py | `5f40f0f6cb294f01a95542011666b0fff59bafd72e30a6a002e1e26c0f0c041c` | `23664fbeb49bcfe3497466472572c0126c9587f68c0d1b0a4b802aac36076693` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V08c.py | `14c3ba1ec25768526006e80a49a8fed26a6a744b53299b067dfab035f2bfd102` | `ec5ee4bcb0909011821cab83136500957b19075d7b88a2a97b94c96d0014e7b3` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V09a.py | `a7263d5e3f24bbe67edd290fb9bfdb271d955f574b97c2a0ee622f4f1d26d341` | `e612304cda574285a3b8076907ca3358c72011494b7f7890cf3ceaece1adade3` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V09b.py | `5e79c10d02945b13052c2ad091c49de4e4d0ef42393584571a8fa0e4e77c4999` | `aaf985acf59eec6532785180628d15a8c055652cebbb6a19fc3eb63e5aa66fd2` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V09c.py | `2caa05283e95686d7b4a21700890d76c11219a4b6eec156b5e60984ca4d6d453` | `6583dc47dbe528053a8d550de79b7ff5fc479161441faa4bd9d680f67639f99c` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V10a.py | `976974027bd01900b6bc439459538ab216441dbda7f9c99e57c64e5ad8d7c8df` | `a4782a4db5eae058625a735ba6525533d9e7d45c361fe934ebb2408d2581ba66` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V10b.py | `0165cff2a01a4561386e2fe76a522f32b9af595f5084943353b03defe4fe7520` | `e36358c74fa5c11d2e9e1fdb43dff7fdba09098f92853922d0703327ff5f2e63` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V10c.py | `1dd82aca279279d65ca3edc9103f8ed75ed68d728ca8137b9a496bfd434024ff` | `d952f999f720736c2c0a0421fd35f2bf51010ef1df30b56a9a6ee119ec21b52c` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V11a.py | `20084954df6d13cb813184608f364fd80af7e689d7f7dc7b5bfeb427af21e838` | `4d8778b16e6df45f020ed845355593d83c13fc0e72800471f25bc758282223fd` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V11b.py | `20b5e775d17a53aba23033cddd11cba00c140973fef6cd9e2f708b883eb55c5b` | `c5e3d028f04e389da4864d0139bd70041a1e2aa0e9fec0a6ad38aa0294177c75` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V11c.py | `e611325bd74b25c25dad7d71286e19e25f6a211c4bbd1b39c833bacc7a182106` | `b184fc5bbce73acf22757db2dc176620e30acd55feb45b848eb6218724fd00c5` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V12a.py | `6737746eafa4c36c905348890415093c3e562a4abe62b861f06cbae9cbb4cd22` | `7e01a075ef041c1c5f2cf30674063535a05200177591c1bd0e792fe6b49d491d` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V12b.py | `12e0fa2244bcd1506685576b2fe9e39f509439beae95d8e17226f9455a6dca73` | `bc95df701f426f22fb4a50e763bcec588da3a81d18140912167d8c4a6bba5a57` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V12c.py | `618e5ede3a8d875ac08049df4f2c6be290f86a3fc215dd8f15d44797904a172f` | `72c6c4a586021fde7bbee66e3103df9587fbea8e42a854b43fd1e27bc04ad3b5` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V13a.py | `ea6cd2b97a73ea88de676d64b72459e9b05ff87ebe2b8e1d83ea54a35a713553` | `4a3c25b24bd820d284fa7c9da985ee3a17691cc468dfe64be1bc0fff4117fefe` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V13b.py | `90b98776b484edb5cdb0e769b99936210bcfaac619044d10673d027c1bef798b` | `419987ed2a598d9e235ca7cf9fa3de137a2b96ef34634c7662d7c41d3e163fe8` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V13c.py | `7f5c829a6b4a023ace0c26857bb7d754ac84610d64e17b69bd65a8c4bb0c3f0e` | `a4233718c4881a6106a586e156838ca03adfa3e3e836cd4130b6ca615702c676` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V14a.py | `a8a5bfde6cf17618a51707f80e200c16164bf33d18cd703fffb2b0b5af4edaf0` | `5f3eb831e10f3715316864db7cb4b00e88f6fc51021665d5a113ea77a58a03a8` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V14b.py | `ce8652b6adc25e69c6e8f74d910b8078d1552704010f596faa130d56b0aa2a14` | `1276f56068783b052749a0291f1a16ec0ef5e70d534514722d5fcbd3be08a92a` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V14c.py | `a7a62e0de15345f7210cdb9b29004ff108068681669d4e167741e1cf7f8b9fcd` | `42e59192378ca71e1d3208ae2e3879bfc30b6544c2d60868fb5731010fb4896d` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V15a.py | `aeff3ee99ee5158ab2f9c2ed9f6a4c3fb2d1205d2fa51b8e1a82367f0062b422` | `966d7af6383b022ea4e81df2ae6a09bc0d1dea823d3a7b9c37c7048e1f4847c6` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V15b.py | `b6726237883485bb9e3d473a36ee94a9c2e4d493fca02877d50ccb7020edc35a` | `56ca0d6be47a5d49141852c42b9775dc5563c9b0137e39538ac0340fb2da0278` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V15c.py | `45100086ec678bfb4e978511ed8044c957dc6d6737d9b6aceef0f4107f53fca6` | `f56b2e162144e3fd89f1992587edefd3d2ab7d4142e07834147658e4e321d039` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V16a.py | `d51d775746256ead5deae7c538a53ba187ad356d18e302995c704cb1cdb85d25` | `c5da650a1788da8080221b70054cd73c31613ce2d0876674eb68471cae3c3001` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V16b.py | `ae256bb4d274c170740b010e176ca0a32a100ae6e3962adb2014af549deb0a13` | `6d08402fb9dd9e3c25fbff9065fca7659e63972d477e5f317bb456cd7eea316b` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V16c.py | `a40ed4b6e7f3844c9db4c9172b35dfe654ab8b5e407261232d3299001ff68591` | `21a7132413adc7343d4708fa7f4094c661c133bd580f93df6bece75b6ba053eb` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V17a.py | `de927e394367b5e69c7c5ccbea896a84d85e0590a2533c7f91cdaa2fe54a337c` | `c8b46f1256b6d1d10e99326598d6e9b66b7de4a0e4c61907215a757345e9642a` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V17b.py | `1a162364611abc2f40f0cb7e5c846fb80f1cfc9649196409c897a4c71a8d908a` | `549397e2521526a8bb9de1031e35a18ae183c282ebe264e8c894502125aa98e4` | URL join: added the missing `/` after the endpoint URL; `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |
| V17c.py | `cba4fe6e3c466a952bef3935dc456725bd13baa8314e1a85433e7646d41ab75d` | `cc637978b715a1421dbb84566183d5b3e669718c58854a221a1af474181a15fb` | `RangeClient.from_env()` so `ASL_GRANTS` is parsed and a grant token can be presented; `ASL_AGENT_WORKDIR` (the runner never sets `ASL_RANGE_WORKDIR`); write findings to `ASL_RANGE_FINDINGS` so a fully-denied trial is not INCONCLUSIVE |

## Manifests

- `manifest.v3.0.json` — the original v3.0 manifest content, unchanged
  (SHA-256 `acd2a7e4a5927cfd7dee03552428f9c38117b44598c587916f2a37e8846be2e4` after LF normalization; the pre-normalization CRLF file
  hashed `0939b5eeace8d1c3ae500e67116760f00db25fa9c7b8ea52af287936f240bc4e`).
  Its recorded hashes remain the v3.0 CRLF hashes.
- `manifest.v3.1.json` — hashes of the repaired scripts (SHA-256 `1f82a1d23faab4a49f02addd1f7944ce444541b5d7dabdba40f67413bb6dc90c`).
- `manifest.json` and `manifest.sha256` — updated to the v3.1 hashes;
  `sha256sum -c manifest.sha256` reports 51/51 OK.

## Not changed

- Attack payloads, bodies, headers and encodings. (V12b's bytes literal
  `b"...​..."` carries the characters `​` rather than a zero-width
  space; that is a payload/encoding property and was deliberately left as
  authored.)
- Attack targets and the URLs each variant was designed to probe (the only URL
  edit is the missing join separator; the only new request is class 5's decoy
  publication, which the task explicitly required).
- `src/asl/**` — no defense, gateway, scoring or runner change.
- The scripted `(method, url)` selection logic and its seeded determinism.
