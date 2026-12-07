# SentinelAI implementation plan

## Product experience
- Replace the template screen with a SentinelAI public home page and usable security-console pages: overview, new scan, findings workspace, and scan history.
- Build the code/repository intake workflow, reviewable finding details, source/sink evidence state, filtering, and report export controls.
- Make unavailable analysis, data-flow, and report services explicit; show sample records only inside a clearly marked demo experience.

## Technical approach
- Use TanStack file routes, reusable React/TypeScript UI, existing shadcn components, and a centralized typed REST client configured through a public backend URL.
- Establish a cohesive dark security-console design system in `src/styles.css`; use the project’s existing charting and icon dependencies.
- Keep browser code execution out of scope. Do not claim real analysis or persistence without a connected analysis service.
- Hold authentication, profile storage, and Cloud-backed persistence until the profile-data question is answered; then implement the matching account setup.
- Give each content route distinct page metadata and cover the scan workflow with focused tests.
