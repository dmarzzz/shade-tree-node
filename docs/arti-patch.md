# Temporary Arti descriptor phase-budget backport

Related to [#555](https://github.com/dmarzzz/shade-tree-node/issues/555).
The two Cargo overrides pin a reviewed commit in [RonTuretzky/arti](https://github.com/RonTuretzky/arti),
a temporary source fork of the published `tor-dirclient` and `tor-hsclient` 0.46.0 crates.
The fork retains Tor Project attribution, MIT/Apache-2.0 licenses, archive checksums
and the canonical upstream source commit in `PROVENANCE.json`.
Other dependencies remain on crates.io; their locked versions are unchanged.

A circuit round-trip estimate bounds request write/flush and response headers.
It must not preempt the existing fixed 10-second body-read budget. The patch
separates those phases without resetting the body timer on progress or changing
circuit deadlines, retries, request counts, byte bounds or descriptor validation.
The fork's offline regression compares both policies under synthetic delays,
including stalls, write/flush failures, refusals, size limits and invalid bodies.
CI tests the exact Git checkout resolved by Cargo, so its test revision cannot drift.

The correction is prepared against [official Arti main](https://gitlab.torproject.org/tpo/core/arti);
MR submission is pending authenticated Tor Project GitLab access. This is not an
upstream release. Remove both overrides and the temporary source allowance after
an accepted compatible release, then regenerate the lockfile. Newer Arti has a
60-second body default, which needs explicit review when upgrading from 0.46.
