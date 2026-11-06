# Third-party licences and vendored files

Anything this repository ships inside its own tree, rather than installs from a
package index, is listed here with the hash that identifies the exact bytes.
The dependency locks carry their own sha256 values (see `requirements/`);
this file covers the code that arrives by copy and therefore has no lock.

## htmx -- `src/asl/dashboard/static/htmx.min.js`

| | |
|---|---|
| Package | `htmx.org` |
| Version vendored | **2.0.11** |
| sha256 of the vendored file | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717` |
| Size | 52,182 bytes |
| Licence | Zero-Clause BSD (0BSD) |
| Upstream | <https://github.com/bigskysoftware/htmx> |

Superseded: `1.9.10`, sha256
`b3bdcf5c741897a53648b1207fff0469a0d61901429ba1f6e88f98ebd84e669e`. It was
replaced under hardening item 8.8; the last security advisory the project
tracks against 1.x is the general drift of an unmaintained vendored copy, and
2.0.11 is the current release line.

**How the hash was obtained (recorded so the next person can re-run it).**
The file was taken from three independent sources and all three produced the
digest above, which is why one mirror cannot be the sole authority:

```sh
# 1. the npm registry tarball, whose own sha1 was checked first
curl -s https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz | sha1sum
#   a85363c4c5af94cd634df04c4b83d06dd0e91aa7  -- matches npm's dist.shasum
tar xzf htmx.org-2.0.11.tgz package/dist/htmx.min.js && sha256sum package/dist/htmx.min.js

# 2. unpkg, serving the registry package
curl -s https://unpkg.com/htmx.org@2.0.11/dist/htmx.min.js | sha256sum

# 3. jsDelivr, a different CDN with a different origin
curl -s https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/dist/htmx.min.js | sha256sum
```

`tests/test_dashboard_csp.py::test_the_vendored_htmx_matches_its_recorded_hash`
re-computes the digest of the file in the tree and compares it with the value
in this table, so a silently edited vendored script fails the suite.

**Licence text (0BSD, verbatim from `LICENSE` in the npm package):**

> Permission to use, copy, modify, and/or distribute this software for any
> purpose with or without fee is hereby granted.
>
> THE SOFTWARE IS PROVIDED “AS IS” AND THE AUTHOR DISCLAIMS ALL WARRANTIES
> WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
> MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
> SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
> WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
> OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
> CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

## `src/asl/dashboard/static/dashboard.css`, `dashboard.js`

Written for this project, no third-party code. They exist because the dashboard
is served under `Content-Security-Policy: default-src 'self'`, which refuses
inline styles and scripts (item 8.8).
