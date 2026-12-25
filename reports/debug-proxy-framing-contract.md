# Server debug-proxy framing contract — gate 142

WRITE-ONLY repair for support-debug finding 7 and test defects 12. This session
made source/report edits only. It did **not** run cargo, rustc, tests, builds,
pnpm, formatters, generators, migrations, network operations, or live systems;
it did not commit or push. All tests below are written but **not run**.

## Owned files

- `crates/libredev-server/src/agents/debug_proxy.rs` — production framing and
  inline tests/fixtures only.
- `reports/debug-proxy-framing-contract.md` — this report.

No agent, CLI/support-bundle, other server-domain, generated, Cargo, ledger,
`FEATURES_IMPLEMENTED.md`, or `continue.md` files were changed.

## Exact upstream framing contract

The reply head remains bounded by `MAX_UPSTREAM_HEAD_BYTES` (16 KiB), and the
same `BufReader` consumes head and body. Framing selection is now explicit:

| Reply headers | Selected framing | Required behavior |
| --- | --- | --- |
| One valid `Content-Length`, no `Transfer-Encoding` | `ContentLength(n)` | Read exactly `n` bytes. Early EOF/read failure is a sanitized `503`. A declared body above the proxy bound returns the bounded prefix, appends `PROXY_TRUNCATION_MARKER`, and answers `200` with `X-LibreDev-Logs-Truncated: true`. |
| One `Transfer-Encoding: chunked` (case-insensitive), no `Content-Length` | `Chunked` | Require CRLF-terminated chunk-size lines, exact CRLF after every chunk's data, a zero terminal chunk, and a CRLF-terminated trailer section ending in a blank CRLF line. Invalid sizes/terminators/trailers and premature EOF are sanitized `503` responses. The proxy bound may still produce the explicit truncated `200`. |
| Neither header | `CloseDelimited` | Read through clean EOF. Empty and non-empty EOF-terminated successes remain valid and byte-exact. Crossing the proxy bound returns the prefix plus marker with `truncated: true`. |

A present `Content-Length` is never treated as absent. Empty, non-decimal,
signed, comma-separated, overflowing, repeated (including repeated identical),
or otherwise invalid values are rejected. Conflicting duplicates are rejected;
identical duplicates are also rejected to keep this internal contract
unambiguous. `Transfer-Encoding` plus `Content-Length`, unsupported transfer
codings, and repeated `Transfer-Encoding` fields are rejected rather than
silently choosing one framing. Malformed header lines and over-long heads are
likewise errors.

These head/body framing failures travel through `unavailable`, producing the
public `503 Unavailable` envelope. They never become a complete `200`, and
EOF bytes can no longer reclassify an invalid length as close-delimited.
Premature EOF in a chunked body is also an error, not a partial success. The
only partial-success path is the proxy's own enforced byte bound.

Existing upstream non-`2xx` behavior is preserved: validly framed local `400`,
`404`, `405`, `500`, and other error answers map to sanitized `503` responses
with stable status-specific reasons. Upstream error bodies are never reflected.

## Completeness and public error details

- Only trimmed, case-insensitive exact `true` and `false` completeness values
  are trusted.
- A missing or unparseable value on a `2xx` still means `truncated: true`.
- Conflicting repeated completeness fields fail closed to `truncated: true`;
  identical repeated values retain their agreed meaning. A later `false` can
  no longer override an earlier `true`.
- Any proxy-bound cut overrides an upstream `false`, appends the explicit
  marker, and serves `truncated: true`.
- A false completeness header cannot legitimize malformed framing: framing
  errors still produce `503`.
- Framing parser errors use stable detail without echoing chunk sizes or other
  peer-controlled values. The existing `sanitize_detail` boundary still scrubs
  credentials/compact JWS material, collapses controls and whitespace, and
  bounds detail to 180 characters.
- Dial failures still use the static per-variant `dial_reason` mapping; peer
  `DialError::Unavailable` messages are not reflected. The unwired backend's
  internal wiring-handoff message therefore remains internal. Its exact public
  message is:
  `Agent runtime logs are unavailable: the agent is not reachable`.
  It does not expose `handoffs`, report paths, or backend-wiring details.

## Test-source repairs

- Added a shared test-only `read_request_head` helper with a 16 KiB bound. It
  reads through the blank line and returns; it never waits for request EOF.
- `ScriptedAgent` and `FloodingAgent` both use that helper. Production still
  writes and flushes the request without closing its write half, so the
  peer-death watcher behavior is untouched.
- `FloodingAgent` still deliberately floods past 12 MiB and keeps its response
  stream open. Its regression test now explicitly requires a successful `200`,
  the exact bounded-prefix-plus-marker length, and `truncated: true`.
- The unwired test now asserts the static public reason and absence of internal
  handoff details instead of incorrectly expecting the discarded internal
  `DialError` message.

## Tests written, not run

New or strengthened inline coverage in `debug_proxy.rs` includes:

1. `reply_head_rejects_invalid_duplicate_and_conflicting_framing` — invalid,
   empty, comma-separated, duplicate identical/conflicting lengths,
   `Transfer-Encoding`/`Content-Length` conflicts, unsupported codings, and
   repeated transfer encoding.
2. `malformed_or_incomplete_chunk_framing_is_never_a_partial_success` — bad
   data terminators, missing terminal chunks/final CRLF, and non-CRLF metadata.
3. `malformed_success_framing_is_a_sanitized_503_never_a_complete_200` —
   route-level invalid and duplicate lengths, short fixed bodies, invalid chunk
   terminators, malicious chunk-size text, credential non-reflection, control
   character collapsing, and public `503` status.
4. `valid_close_delimited_successes_reach_eof_without_losing_bytes` — valid
   empty and non-empty close-delimited `200` responses with `truncated: false`.
5. `conflicting_truncation_headers_fail_closed_but_identical_duplicates_do_not`
   and `invalid_or_conflicting_truncation_headers_never_claim_completeness` —
   parser and public completeness behavior.
6. `an_agent_error_answer_is_honest_unavailable_not_empty_success` — retained
   `400`/`404`/`500` coverage, added `405`, and asserted stable sanitized public
   details without upstream body reflection.
7. `an_unwired_backend_answers_unavailable_with_only_the_static_public_reason`
   — exact static message, `Unavailable` code/`503`, and no internal handoff
   leakage.
8. `a_stream_beyond_the_proxy_bound_is_cut_marked_and_flagged` — corrected
   flooding fixture and explicit flooding-success assertion.

Existing fixed-length, chunked reassembly, missing-header, body-bound, head-
bound, sanitizer, cursor, and timeout tests remain in place.

## Required later validation (executor; not performed here)

```sh
cargo fmt --all -- --check
cargo test -p libredev-server --lib agents::debug_proxy::tests
cargo clippy -p libredev-server --all-targets -- -D warnings
```

A later integration smoke should additionally verify that a compliant agent
returns byte-exact `200` log reads, an unwired/older agent returns the static
sanitized `503`, and malformed framing is never persisted by a support-bundle
consumer as a complete log response.
