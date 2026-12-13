# Task 10 Verification Report (Relay names hardening)

Date: 2026-12-12  
Repo/worktree: `/Users/perhats/Documents/GitHub/localxyz/relay-names`  
Branch: `feat/names`  
Start HEAD: `0c1ca5af`

## Command log and results

1. `git rev-parse --show-toplevel && git branch --show-current && git rev-parse --short HEAD`  
   **PASS**  
   Confirmed correct worktree/branch/HEAD:
   - `/Users/perhats/Documents/GitHub/localxyz/relay-names`
   - `feat/names`
   - `0c1ca5af`

2. `cargo +nightly fmt --all`  
   **PASS** (exit 0, no output)

3. `cargo clippy --locked --all-targets`  
   **PASS**  
   - `Finished 'dev' profile ...`

4. `cargo test --locked --lib`  
   **FAIL (expected pre-existing, non-regression)**  
   - Summary: `103 passed; 2 failed; 4 ignored`
   - Failing tests:
     - `interop::settler::layerzero::contracts::tests::test_layerzero_diagnostics_ethereum_mainnet`
       - Reason: DNS/network resolution failure against `https://eu-central-mainnet.rpc.ithaca.xyz/`
     - `types::slots::tests::test_comprehensive_erc20_mapping_discovery`
       - Reason: assertion `USDT should not be Unknown`
   - These match known pre-existing failures listed in the task constraints.

5. `cargo test --locked --test tests -- names`  
   **PASS**  
   - `1 passed; 0 failed` (`names_capability_permit_and_sponsored_claim`)

6. `INSTA_UPDATE=no cargo test --locked --test tests -- rpc_snap`  
   **PASS**  
   - `15 passed; 0 failed`
   - Snapshot check stable with `INSTA_UPDATE=no`.

7. `docker build -f Dockerfile --build-arg BUILD_PROFILE=release -t ghcr.io/local-xyz/relay:v0.1.8-dev .`  
   **PASS**  
   - Built and tagged `ghcr.io/local-xyz/relay:v0.1.8-dev`
   - Build warning observed (non-fatal): vergen git metadata fallback/defaults due missing path
     `/Users/perhats/Documents/GitHub/localxyz/relay/.git/worktrees/relay-names`.

8. `docker run --rm ghcr.io/local-xyz/relay:v0.1.8-dev --help | grep names-sponsored`  
   **PASS**  
   - Help output contains:
     - `--names-sponsored [<NAMES_SPONSORED>]`
     - Sponsor behavior description.

9. `docker images ghcr.io/local-xyz/relay:v0.1.8-dev`  
   **PASS**  
   - Image: `ghcr.io/local-xyz/relay:v0.1.8-dev`
   - Image ID: `f0fb339310ed`
   - Disk usage: `361MB`
   - Content size: `101MB`

10. `git status --short`  
    **PASS**  
    - Clean tree before ledger update.

11. `git add .superpowers/sdd/progress.md && git commit -m "chore: ledger for names hardening"`  
    **FAIL**  
    - `.superpowers/sdd/progress.md` ignored by `.gitignore`.

12. `git add -f .superpowers/sdd/progress.md && git commit -m "chore: ledger for names hardening"`  
    **PASS**  
    - Commit created: `5b97a862c146de9f0b1979af0452a07c55797554`
    - Message: `chore: ledger for names hardening`

13. `git rev-parse HEAD`  
    **PASS**  
    - Confirmed HEAD: `5b97a862c146de9f0b1979af0452a07c55797554`

## Ledger update completed

Updated `.superpowers/sdd/progress.md` with Task 10 entry including:
- full verification outcomes,
- known non-regression failures,
- local dev image verification and metadata,
- note that this image is local-only and release steps remain a separate ship decision:
  merge to `main`, tag `v0.1.8`, CI multi-arch publish, SDK repin.

## Final verification outcome

- Names-related tests: **PASS**
- `rpc_snap` snapshot check (`INSTA_UPDATE=no`): **PASS**
- Docker dev image build (`v0.1.8-dev`): **PASS**
- Non-names library failures: **present but expected/pre-existing**

## Final-review fixes (feat/names @ 5b97a862 baseline)

- Extended `NamesConfig.max_permits_per_hour` docs to call out unauthenticated-address keying risk, address-lockout/grinding caveat, and recommendation to leave unset until authenticated requests or per-IP controls exist.
- Added names-registry lookup diagnostic in `wallet_prepareNameClaim` via `.inspect_err(...)` before mapping to `UnsupportedCapability`.
- Reworded sponsorship docs on `NamesCapabilities.sponsored` and `NamesConfig.sponsored` to clarify best-effort behavior and optional daily-budget exhaustion.
- Added startup validation warnings for invalid reserved-name entries (without mutating entries), plus a focused unit test proving invalid entries do not alter lowercase `is_reserved("admin")` behavior.
