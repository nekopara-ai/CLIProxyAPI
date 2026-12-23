# Offline Dubias reference data

Set `credentials.fingerprint.engine` to `dubias` in config v8 to run the
[official Go SDK](https://lm.ikale.io/docs/en/sdk/) locally. Omission or
`modeltrace` keeps the original classifier and supports its optional
`bank-file`. The two data formats are incompatible.

The SDK generates three randomized challenges per model. Each challenge
asks for a distinct number of integers in the range 292–332, with values
from 1 to 355. The monitor retains its single-credential Responses transport,
completion checks, budget, retry policy and model-specific cooldown.
Only three valid replies with a calibrated score can produce a verdict.
An incomplete round keeps the existing pending semantics. A complete
`not_model` result is inconclusive and blocks that model pending a retry.
A score ranks models in the reference set and does not prove identity.
`reject-luna` accepts any non-Luna prediction, even below the threshold.
Use `exact` for comparisons with the expected model ID.

No credentials, prompts or replies are sent to the website. There is no
online data refresh or extra tokenizer probe. Switching engines keeps the
existing schedule and eligibility. Old scores are marked stale until the
corresponding model runs again. Switching back works the same way.

## Source and update checks

* [Dubias](https://github.com/Ikaleio/dubias/tree/567fb2bf8c381a30f5871a7311babc1530cb7492), Go module `sdk/go/v0.4.0`, MIT. The upstream license is identical to [LICENSE.ModelTrace](../LICENSE.ModelTrace).
* [bundle.json](https://lm.ikale.io/data/bundle.json) was built at `2026-12-22T07:32:45.044Z` with 89 models. Its SHA-256 is `2a21b5f395e41fdcc8926a0f53c63d7925e930b6a3de255b8ee845febe1d980b`.
* `shared_detector.bin.zst` concatenates the manifest's two parts under `https://lm.ikale.io/data/chunks/` in order. Its SHA-256 is `fd3d6deab65cb1722e1f80014fd7a46d182b841ba79449dea079bb2d66c73332`. The decoded SHA-256 is `3910a6041914fdcee18b55bbd7e210a1d59164087365d81e934023549a8b0a82`, identical to the repository's `data/shared_detector.bin`.
* `../../testdata/dubias.json` contains public reference replies 10–12 of the first collection of each selected model in `data/unified_reference.jsonl`. These are regression fixtures and cannot measure accuracy on independent traffic.

Refresh the SDK and both assets together. Verify the decoded hash against
the manifest and upstream Git data. Update the pins in `dubias.go` and
compare results with the upstream SDK conformance cases before updating
expected scores. Run `go test ./internal/fingerprint ./internal/config ./internal/api/middleware`
and the repository suite. Confirm that a deployment keeps its existing
compression behavior and that the SDK can load without network access.
