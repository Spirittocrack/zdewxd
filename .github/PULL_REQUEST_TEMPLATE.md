## Summary
<!-- Briefly explain what this PR changes and why. -->

## Related Issue
<!-- e.g. Closes #12 -->

## Type of Change
- [ ] Bug fix
- [ ] New feature / enhancement
- [ ] Consensus / state-transition change (must be activation-block gated)
- [ ] Bot / RPC / tooling / documentation

## Verification Checklist
- [ ] `cargo test --workspace` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] If consensus rules changed: gated behind a future activation block and preserves replay determinism from genesis `112549930`
- [ ] No private keys, `.env` files, or secrets included
- [ ] If AI-assisted, I have personally reviewed and tested all changes
