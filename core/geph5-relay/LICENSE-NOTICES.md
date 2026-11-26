# Third-Party Notices for `core/geph5-relay` (`libgeph5.so`)

`core/geph5-relay` compiles into a standalone Android native executable
(`libgeph5.so`, analogous to `libpsiphon.so` and `liblyrebird.so`) launched via
`ProcessBuilder` and connected over loopback `127.0.0.1` SOCKS5 / HTTP proxy.

## Upstream Protocol Libraries (`ISC` License)

The wire-protocol crates linked from
[`geph-official/geph5`](https://github.com/geph-official/geph5) at commit
`c07b6ef2a06c8129be6c96bf1d4e1c88345e325a` (`v0.5.0`):

- `geph5-broker-protocol` (`0.5.0`, `ISC`)
- `geph5-misc-rpc` (`0.5.0`, `ISC`)
- `geph5-rt` (`0.3.8`, `ISC`)
- `geph5-stats` (`0.1.1`, `ISC`)
- `mizaru2` (`0.2.21`, `ISC`)
- `nanorpc-sillad` (`0.2.2`, `ISC`)
- `picomux` (`0.3.3`, `ISC`)
- `sillad` (`0.3.3`, `ISC`)
- `sillad-conntest` (`0.3.3`, `ISC`)
- `sillad-hex` (`0.2.2`, `ISC`)
- `sillad-meeklike` (`0.2.2`, `ISC`)
- `sillad-sosistab3` (`0.3.3`, `ISC`)

```text
Copyright (c) Gephyra OÜ / Geph Project Contributors

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

## Relay Daemon Source (`MPL-2.0`)

`core/geph5-relay` itself is licensed under the Mozilla Public License 2.0
(`MPL-2.0`), ensuring compatibility with any concepts adapted from upstream
`geph5-client` while keeping `core/aether/` (`MIT`/`Apache-2.0`) and Arena's
JNI libraries completely separate at both source and process boundaries.
