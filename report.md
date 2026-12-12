# Bug report: `shadenet init --dir <relative-path>` writes paths into config.toml that double up when the config is loaded

**Version:** `shadenet 0.7.5 (commit 3378fc0de567)`, built from source with
`cargo build --release -p shadenet-cli --features live` (Rust 1.99.0)
**OS:** Linux x86_64 (NixOS)
**Impact:** confusing failure of every command that loads the generated config;
no data loss, trivially recoverable by hand-editing `config.toml`.

## Summary

`shadenet init --dir .shadenet` writes the `--dir` value **verbatim** into the
generated `config.toml`. But when any command later loads a config file,
relative paths inside it are resolved against the **config file's own
directory**. Passing `--config .shadenet/config.toml` therefore resolves the
recorded `.shadenet/identity.json` to `.shadenet/.shadenet/identity.json`,
which does not exist.

## Reproduction

```sh
shadenet init --dir .shadenet          # creates .shadenet/{identity.json,proxy-token,config.toml}
shadenet status --config .shadenet/config.toml
```

Output:

```
status: config: read identity .shadenet/.shadenet/identity.json: No such file or directory (os error 2)
```

Every command that loads the config fails the same way (`status`, `proxy`,
`fetch`, …). With an **absolute** `--dir` the problem does not occur; it only
bites when `--dir` is relative.

## Root cause

Two behaviors combine:

1. **`crates/shadenet-cli/src/live.rs` (init, ~line 1320)** — the generated
   config body embeds the identity/token paths as constructed from the
   `--dir` argument, without normalizing them relative to the config file or
   absolutizing them:

   ```rust
   let body = format!(
       "# ShadeNet client configuration. Flags and SHADENET_* variables override these.\n\
        network = {network_value:?}\n\
        identity = {:?}\n\
        proxy_token_file = {:?}\n\
        listen = \"127.0.0.1:8118\"\n",
       identity_path.display().to_string(),
       token_path.display().to_string()
   );
   ```

   With `--dir .shadenet` this writes:

   ```toml
   identity = ".shadenet/identity.json"
   proxy_token_file = ".shadenet/proxy-token"
   ```

2. **`crates/shadenet-cli/src/config_file.rs` (load/parse, ~line 115)** —
   relative paths in a config file resolve against the config file's parent
   directory:

   ```rust
   parse(&raw, path.parent()).map_err(|e| format!("config {}: {e}", path.display()))?;
   ```

   So `.shadenet/config.toml` + `identity = ".shadenet/identity.json"`
   resolves to `<cwd>/.shadenet/.shadenet/identity.json`.

The parse-side behavior is deliberate and documented ("Relative paths resolve
against `base`"); the inconsistency is that **init** records paths that are
relative to the *invocation cwd* while the consumer interprets them relative
to the *config file*.

## Suggested fix

In `init`, before writing `config.toml`, re-base the recorded paths onto the
config file's directory, e.g. (paths are known to sit inside `--dir`, next to
the config when it is created there):

```rust
let config_dir = config_path.parent().unwrap_or(Path::new("."));
let rel = |p: &Path| -> String {
    p.strip_prefix(config_dir)
        .map(|rest| rest.display().to_string())
        .unwrap_or_else(|_| p.display().to_string())   // fall back to absolute
};
let body = format!(
    "... identity = {:?} proxy_token_file = {:?} ...",
    rel(&identity_path), rel(&token_path)
);
```

That yields `identity = "identity.json"` / `proxy_token_file = "proxy-token"`
for a config written inside the same `--dir`, keeps the checkout relocatable,
and falls back to an absolute path when `--dir` and the config location
diverge. A regression test could assert that
`init --dir X` followed by a config load with `--config X/config.toml` (run
from a different cwd, and with a relative `X`) finds the identity.

## Workaround (what I applied)

Edit the generated config to be relative to the config file's directory:

```diff
-identity = ".shadenet/identity.json"
-proxy_token_file = ".shadenet/proxy-token"
+identity = "identity.json"
+proxy_token_file = "proxy-token"
```

After that, `shadenet status --config .shadenet/config.toml` works (embedded
Arti bootstraps, canopy verifies, identity is found). The identity, proxy
token and funding key files themselves were never affected — only the recorded
paths.
