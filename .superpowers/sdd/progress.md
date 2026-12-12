# Relay-native names — progress ledger
Plans: grid-markets-restart/docs/superpowers/plans/2026-12-12-names-in-relay-{rust,sdk}.md
Relay worktree: /Users/perhats/Documents/GitHub/localxyz/relay-names (branch feat/names, base 27b8a24b)
SDK repo: /Users/perhats/Documents/GitHub/localxyz/grid-markets-restart (branch feat/names-integration, plans committed at f55b37d2)
Relay Task 1: complete (commits 27b8a24b..e4764a7b, review clean)
  Minor (for final review): --names-sponsored needs explicit value & silently ignored without names section; merge_relay_config untested; forward-looking doc comment on names_key.
Relay Task 2: complete (commits e4764a7b..79ff223b, review clean). NamesService::new is ASYNC; sign_permit(&self, chain_id, name, to, deadline) -> eyre::Result<Bytes>.
  Minor (for final review): pin selector literal 0xb03b87ae in test; assert Permit eip712_encode_type literal; decode calldata in test; broaden is_valid_name cases; redundant SolStruct import; doc note that sign_permit doesn't validate names.
Relay Task 3: complete (commits 79ff223b..b6584b3c, review clean). Relay::new last arg: names: Option<Arc<NamesService>>; accessor Relay::names() -> Option<&NamesService>. cli.rs Args literal gained names fields (Task-1 compile gap fixed here).
Relay Task 4: complete (commits b6584b3c..e73ae7ce, review clean).
  Minor (for final review): log level for registry resolution failures (warn vs debug for transport errors); no per-chain registry cache; no test of the no-code gateway path.
Relay Task 5: complete (commits e73ae7ce..5337b512, review clean). NamesError enum -> RelayError::Names, all 4 variants -32602; messages: "unsupported capability: names" / "invalid name: {n}" / "name taken: {n}" / "registration is open; no permit needed".
  Minor (for final review): response-side serde test missing; idRegistry fetched before trustedOnly gate (wasted RPC in open mode); "normalized" doc wording; shared -32602 code means SDK string-matches.
Relay Task 6: complete (commits 5337b512..409c0740, 2 commits, review approved after 1 fix round). Fix: clause (a) accepts ERC-7821 self-call sentinel Address::ZERO (zero-value) — generated key-auth calls use it; clause evaluation order is fail-closed for zero-address gateway.
Relay Task 7: complete (commits 409c0740..0505fc0c, 2 commits, review clean). Names e2e green; catch_invalid_delegation deterministic-pass (earlier failure = controller cache cross-contamination); test_basic_concurrent + LayerZero artifact tests pre-existing local failures.
  Minor (for final review): assert names_signer != eoa when TEST_EOA_PRIVATE_KEY overridden.
SDK Task 1: complete (commits f55b37d2..10e9e54b, review clean). Exports: Rpc.wallet_prepareNameClaim.{Parameters,Request,Response}; chainId=u.number(), bigints=u.bigint(). Baseline pre-existing check:types failures: apps/ui-playground @porto/ui, test/src/prool.ts:168.
  Minor (for final review): absence test could use 'in' check; no null-rejection/recovery-param test coverage.
Relay Task 8: complete (no commits; image ghcr.io/local-xyz/relay:names-dev built, --names-key/--names-gateway/--names-sponsored flags smoked OK).
SDK Task 2: complete (commits 10e9e54b..c2e57fad, review clean). prepareNameClaim(client, {address, name, recovery?, chainId?}) exported via named list in RelayActions.ts.
- SDK Task 3: complete (commits c2e57fad..736d54e1, review approved; docker/state precondition controller-verified).
- SDK Task 4: complete (commits 736d54e1..2782c1b0, review approved).
- SDK Task 5: complete (commits 2782c1b0..516a22dd, review approved).
- SDK Task 6: complete (commits 516a22dd..4b6c86ec, approved with controller override on casing finding).
- SDK Task 7: complete (commits 4b6c86ec..027c982c, review approved).
- SDK Task 8: complete (commits 027c982c..5bcad9e5, review approved; dialog build failure verified pre-existing).
- SDK Task 9: complete (commits 5bcad9e5..0bd64c75, review approved; browser e2e verified by controller).
- Fix round (post SDK Task 10): commit 1dfd6a75 — fee_payer.is_none() guard on names sponsorship (app sponsor precedence), e2e assertion added, names-dev image rebuilt. SDK Route.test.ts green again.

## Final state (complete)
- Final review C1/I1 fixed: 3070533e + e48296e2 (see relay-fix-security-report.md). Adversarial re-review passed on core; round-2 items fixed and verified. names-dev image rebuilt; SDK battery green against it.
- Branch feat/names HEAD e48296e2, 13 commits over origin/main 27b8a24b.
- Follow-ups: production abuse controls before public sponsorship (rate limits, reserved names, HasName pre-check, spend budget); trustedOnly in capability advert; registry caching; error data codes; publish multi-arch image + repin SDK compose.
- SHIPPED: feat/names fast-forwarded to main (e48296e2), tagged v0.1.7, multi-arch image published (v0.1.7 + latest + e48296e), GH release created. SDK repinned to v0.1.7 (9a4822dd) and feat/names-integration fast-forwarded to grid main. Names battery green against the released image via the default pin.

## Names hardening (plan 2026-12-12-names-hardening-relay.md)
- Task 1: complete (commits e48296e2..4a72ec88, review clean; minors: fmt reflow kept, HashSet::new nit)
- Task 2: complete (commits 4a72ec88..71e04bf3, review approved; deviation: reserved set converted via iter().cloned().collect() due alloy-vs-std HashSet hasher; minors: no eviction of permit_windows entries, fixed-window boundary burst inherent; carry-forward: T6 must consume budget only after sponsors() passes)
- Task 3: complete (commits 71e04bf3..2d66a164, review approved; carry-forward to T9: (a) doc-comment wording on max_permits_per_hour should say "requests" not "permits issued", (b) add e2e/unit coverage that re-claiming your OWN name yields "taken" not "already has a name" to pin check order)
- Task 4: complete (commits 2d66a164..f63fc6b2, review approved; minors: harmless cold-miss duplicate RPC race, no error-path test needed)
- Task 5: complete (commits f63fc6b2..16fe7884, review approved; minors: one extra uncached eth_call per chain per getCapabilities (intentional, value can flip), no open-mode/revert-path test coverage)
- Task 6: complete (commits 16fe7884..e352efad, review approved; design note accepted as deferred: budget consumed per quote not per send, so a permit holder could exhaust daily budget via quote spam -- fail-safe (sponsorship pauses, no fund drain); over-count on unreachable deficit fall-through accepted)
- Task 7: complete (commits e352efad..581ef7af + fix a7fb5c66; Important fixed: DynSigner::from_raw? could abort startup -> now if-let + warning, no error/key text; wording covers unreachable-or-undeployed. NOTE pre-existing upstream issue spotted nearby: funder-owner check at chain.rs~L215 both leaks the funder key/ARN into warning text and can abort startup via ? -- out of scope, flag to user)
- Task 8: complete (commits a7fb5c66..fc3b5053 + fix 2d9e7df9; Important fixed: merge test now seeds a non-default NamesConfig and pins all five fields across four flag scenarios; warning wording made source-neutral; minors: bare-sponsored case cannot distinguish apply-vs-noop with sponsored:true seed, reserved checked by contains only)
- Task 9: complete (commits 2d9e7df9..0c1ca5af, review approved; incl. carry-forwards from T3: doc wording on rate/budget knobs, own-name re-claim pins available-before-nameOf order; minors: stale "permits issued" field comments in names.rs, optional doc nuance)
- Task 10: complete (2026-12-12; verification + image). Ran full suite per brief: `cargo +nightly fmt --all` (clean), `cargo clippy --locked --all-targets` (clean), `cargo test --locked --lib` (expected pre-existing failures only: `test_layerzero_diagnostics_ethereum_mainnet` DNS/network and `types::slots::test_comprehensive_erc20_mapping_discovery` USDT mapping), `cargo test --locked --test tests -- names` (pass), and `INSTA_UPDATE=no cargo test --locked --test tests -- rpc_snap` (15/15 pass, snapshots stable). Built `ghcr.io/local-xyz/relay:v0.1.8-dev` with `BUILD_PROFILE=release`, verified `--names-sponsored` appears in `--help`, and confirmed local image exists (`IMAGE ID f0fb339310ed`, disk usage 361MB, content size 101MB). This image is local-only; release work (merge to `main`, tag `v0.1.8`, CI multi-arch publish, SDK repin) remains a separate ship decision.
