# Repository analysis

Reviewed on 28 December 2026 from shallow clones. This was a time-limited look at licences, file contents and relevant sections, not a full audit.

**No code, schema or text from these projects is included in Bouncer.** The licences are summarised here for engineering purposes; this is not legal advice.

| Repository | Licence | What it contains | Decision |
|---|---|---|---|
| [ATH Protocol](https://github.com/ath-protocol/agent-trust-handshake-protocol) (`bfb92f2`) | OpenATH Limited Open Source License 1.0 | Documentation, a schema, and a console demo whose nonces and signatures are random strings | **Do not copy.** The licence covers registered community members only and bars others from copying, using, modifying or building on it |
| [Handshake Protocol](https://github.com/handshake-ai-protocol/spec) (`276cfa6`) | MIT (code), CC BY 4.0 (spec) | JSON schemas, three test vectors, a partial spec. No runtime code in this repository | Not used. Signed receipts are a candidate for later |
| [A2A](https://github.com/a2aproject/A2A) (`bdd9c9e`) | Apache 2.0 | Specification, documentation and tooling. SDKs are published separately | Deferred. Could carry the messages between agents later |
| [OpenA2A AIP](https://github.com/opena2a-standards/agent-identity-protocol) (`b14813d`) | Apache 2.0 | Identity specification, schemas and scripts that check the documents | Not used. Its rules on single-use nonces and permanent revocation agree with our design |
| [OpenA2A ATX](https://github.com/opena2a-standards/atx-spec) (`4ba6c33`) | Apache 2.0 | Specification, schemas and checking scripts | Not used. Only the file list and licence were checked |
| [Agent Launchpad](https://devpost.com/software/agent-launchpad) | Unknown | The page refused automated access | Not reviewed |

## Consequences

- None of the cloned repositories contains a gateway, policy engine or working handshake that could be dropped into FastAPI. Those parts are original.
- The cryptography comes from the maintained `cryptography` package. The handshake itself is our own challenge-response design and has not been independently reviewed.
- Bouncer does **not** implement and is not compatible with ATH, A2A, AIP or the Handshake Protocol. Do not claim otherwise when presenting.
- If the hackathon requires ATH itself, join the ATH community or get written permission first.
- If MIT or Apache 2.0 code is added later, keep its copyright and licence notices.
- The sealed records in `bouncer/core/store.py` use a hash chain, a long-established public technique. They were written from scratch for Bouncer, to close a gap listed in our own security notes, and use no ATH code, schema or text.
