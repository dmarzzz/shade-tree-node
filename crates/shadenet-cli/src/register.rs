//! Native, Node-free member staking for the Rust client.
//!
//! The funding key is loaded from an owner-only file or an environment variable,
//! signs an EIP-1559 transaction locally, and is never sent to the RPC. The public
//! Sepolia contract and RPC come from the same bundled deployment record as default
//! Elder discovery; explicit CLI/environment values always win.

use shadenet::eth::{Address, Wallet, U256};
use shadenet::member::{
    self, parse_uint, rpc_label, Funding, FundingQuote, HttpRpc, Progress, RegisterOutcome,
};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const DEFAULT_RPC_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_RECEIPT_TIMEOUT_MS: u64 = 180_000;
/// How often the funding wallet's balance is read while waiting for ETH.
const DEFAULT_FUNDING_POLL_MS: u64 = 15_000;
/// How long `register-member` waits for the funding wallet to be funded.
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 3600;
/// Exit code when the funding wallet was not funded within `--wait-timeout`.
const EXIT_NOT_FUNDED: u8 = 4;
/// The file that holds the funding wallet's key, next to the identity.
const FUNDING_KEY_FILE: &str = "funding.key";
/// `0.0001 ETH`: a top-up after a partial payment is rounded up to this so it reads and types
/// well. A first quote is already a round figure (bond plus a reserve rung).
const SEND_GRANULARITY_WEI: u64 = 100_000_000_000_000;
const ANVIL_KEY_0: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const HELP: &str = r#"shadenet register-member — stake a member identity

usage: shadenet register-member --identity identity.json
       shadenet register-member <identity-commitment> [--limit N]
       [--contract 0xaddress] [--rpc-url https://...]
       [--key-file <owner-only-file>]
       [--funding-key <path>] [--wait-timeout <seconds>]

Without --key-file or SHADENET_REGISTER_KEY, register-member pays from a
funding wallet of its own: it creates an owner-only key at --funding-key
(default: funding.key in the network config directory, beside an explicit
identity only on Sepolia; a different pair requires an explicit key except
for the automatic signer on a loopback development chain, id 31337)
the first time, prints the wallet's address and the amount to send (the tier's
bond plus a gas reserve), waits for the balance to cover it, then stakes. The
same command resumes after Ctrl-C; an existing funding.key is reused, never
replaced. --wait-timeout (default 3600; 0 checks once) bounds the wait; an
unfunded wallet at the deadline exits 4 after printing what is still missing
(SHADENET_FUNDING_POLL_MS sets the poll interval, default 15000). Unspent gas
money stays in the funding wallet. The gas reserve is the smallest of 0.002,
0.004, 0.008 ... ETH that covers 1 800 000 gas at the current fee, so the
amount moves only in coarse steps and does not single out its sender; should
fees climb past it while the ETH is on its way, the signer's own balance check
refuses and the same command, run again, re-quotes the difference.

The funding address, the amount and the stake are public on chain, so whoever
sends the ETH is linked to this membership (not to its use: each request
carries an RLN proof that hides which member sent it). To keep your main
wallet out of it, send from a fresh address funded through a large shared pool
(Railgun, Privacy Pools, a CEX withdrawal), and send exactly the quoted amount.
The leftover gas money is tied to the stake too: send it on to a fresh
address, not back to the wallet that funded it.

The staking contract takes the identity commitment Poseidon1(identitySecret)
and derives the member leaf Poseidon2(identityCommitment, limit) itself, so the
bond always pays for the leaf's real tier. --identity reads the identitySecret,
leaf and tier from a Rust-compatible identity file, checks that they match,
computes the identity commitment locally, and never logs the secret. It cannot
be combined with a positional identity commitment. The funding key is
read from --key-file or SHADENET_REGISTER_KEY and signs
locally; it is never accepted as an argument or sent to the RPC. Without an
explicit contract/RPC, the bundled network's staking profile is used.
SHADENET_GROUP_CONTRACT, SHADENET_RPC_URL, SHADENET_LIMIT, and
SHADENET_BOND are the environment equivalents. The RPC must report the network
record's chain id, also with --contract or --rpc-url; SHADENET_CHAIN_ID names
another chain. A loopback RPC that reports chain id 31337 is a local
development chain: there, and only there, a --contract of your own needs no
SHADENET_CHAIN_ID and a public Anvil development key pays when no key is
given. A loopback RPC on any other chain gets the funding wallet. The default
tier is the network record's staked defaultLimit."#;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CliOptions {
    commitment: Option<String>,
    limit: Option<String>,
    contract: Option<String>,
    rpc_url: Option<String>,
    key_file: Option<PathBuf>,
    identity: Option<PathBuf>,
    bond: Option<String>,
    funding_key: Option<PathBuf>,
    wait_timeout: Option<String>,
}

#[derive(Debug, Clone)]
struct Registration {
    registration: member::Registration,
    set: member::StakingSet,
}

fn value_for(args: &[String], index: &mut usize, name: &str) -> Result<String, String> {
    if let Some(value) = args[*index].strip_prefix(&format!("{name}=")) {
        if value.is_empty() {
            return Err(format!("{name} needs a value"));
        }
        return Ok(value.to_string());
    }
    *index += 1;
    args.get(*index)
        .filter(|value| !value.starts_with("--"))
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn parse_args(args: &[String]) -> Result<Option<CliOptions>, String> {
    let mut out = CliOptions::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--help" || arg == "-h" {
            return Ok(None);
        }
        let matched = [
            "--limit",
            "--contract",
            "--group-contract",
            "--rpc-url",
            "--key-file",
            "--identity",
            "--bond",
            "--funding-key",
            "--wait-timeout",
        ]
        .iter()
        .find(|name| arg == **name || arg.starts_with(&format!("{name}=")))
        .copied();
        if let Some(name) = matched {
            let value = value_for(args, &mut index, name)?;
            match name {
                "--limit" => {
                    if out.limit.replace(value).is_some() {
                        return Err("pass --limit only once".into());
                    }
                }
                "--contract" | "--group-contract" => {
                    if out.contract.replace(value).is_some() {
                        return Err("pass only one of --contract/--group-contract".into());
                    }
                }
                "--rpc-url" => {
                    if out.rpc_url.replace(value).is_some() {
                        return Err("pass --rpc-url only once".into());
                    }
                }
                "--key-file" => {
                    if out.key_file.replace(PathBuf::from(value)).is_some() {
                        return Err("pass --key-file only once".into());
                    }
                }
                "--identity" => {
                    if out.identity.replace(PathBuf::from(value)).is_some() {
                        return Err("pass --identity only once".into());
                    }
                }
                "--bond" => {
                    if out.bond.replace(value).is_some() {
                        return Err("pass --bond only once".into());
                    }
                }
                "--funding-key" => {
                    if out.funding_key.replace(PathBuf::from(value)).is_some() {
                        return Err("pass --funding-key only once".into());
                    }
                }
                "--wait-timeout" => {
                    if out.wait_timeout.replace(value).is_some() {
                        return Err("pass --wait-timeout only once".into());
                    }
                }
                _ => unreachable!(),
            }
        } else if arg.starts_with("--") {
            return Err(format!("unexpected argument {arg}"));
        } else if out.commitment.replace(arg.clone()).is_some() {
            return Err("register-member accepts exactly one commitment".into());
        }
        index += 1;
    }
    if out.identity.is_some() && out.commitment.is_some() {
        return Err("pass either a positional commitment or --identity, not both".into());
    }
    Ok(Some(out))
}

#[cfg(test)]
pub(crate) fn registration_defaults_from(
    deployment: crate::BundledDeployment,
) -> Result<(String, String, u64, Option<u64>), String> {
    let default_limit = crate::staked_default_limit_from(&deployment)?;
    let staked = deployment
        .staked
        .ok_or_else(|| "bundled deployment has no live staked admission root".to_string())?;
    Ok((
        staked.contract,
        staked.rpc_url,
        default_limit,
        staked.chain_id,
    ))
}

pub(crate) fn bundled_defaults() -> Result<(String, String, u64, Option<u64>), String> {
    let profile = crate::default_public_profile()?;
    Ok((
        profile.contract,
        profile.rpc_url,
        profile.default_limit,
        Some(profile.chain_id),
    ))
}

fn parse_u256(value: &str, label: &str) -> Result<U256, String> {
    parse_uint(value, label)
}

fn first_contract(value: &str) -> &str {
    value.split(',').next().unwrap_or_default().trim()
}

fn read_commitment(cli: &CliOptions) -> Result<String, String> {
    if let Some(value) = &cli.commitment {
        return Ok(value.clone());
    }
    if io::stdin().is_terminal() {
        return Err("missing commitment (or pipe one on stdin)".into());
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("read commitment from stdin: {e}"))?;
    input
        .split_whitespace()
        .next()
        .map(str::to_string)
        .ok_or_else(|| "missing commitment (stdin was empty)".to_string())
}

/// Load (asking for the passphrase if the file is encrypted) and verify an identity file.
pub(crate) fn verified_identity(
    path: &Path,
    requested_limit: Option<u64>,
) -> Result<member::VerifiedIdentity, String> {
    let material = shadenet::identity::load(path, || {
        crate::passphrase::unlock(path).map_err(shadenet::Error::Config)
    })
    .map_err(|e| e.to_string())?;
    member::verify_identity(&material, requested_limit)
}

fn resolve_registration(cli: &CliOptions) -> Result<Registration, String> {
    let (bundled_contract, bundled_rpc, bundled_limit, bundled_chain_id) = bundled_defaults()?;
    let requested_limit = cli
        .limit
        .clone()
        .or_else(|| std::env::var("SHADE_TREE_LIMIT").ok())
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|limit| (1..=u16::MAX as u64).contains(limit))
                .ok_or_else(|| format!("--limit must be in 1..={}", u16::MAX))
        })
        .transpose()?;
    let verified = cli
        .identity
        .as_deref()
        .map(|path| verified_identity(path, requested_limit))
        .transpose()?;
    let identity_raw = verified
        .as_ref()
        .map(|identity| identity.identity_commitment.to_string())
        .map(Ok)
        .unwrap_or_else(|| read_commitment(cli))?;
    let identity_commitment = parse_u256(&identity_raw, "identity commitment")?;
    let limit = verified
        .as_ref()
        .map(|identity| identity.limit)
        .or(requested_limit)
        .unwrap_or(bundled_limit);
    // The leaf the contract will derive; used for the already-staked checks and the output.
    let leaf = member::leaf_for(&identity_commitment, limit)?;
    let bundled_address = Address::from_str(first_contract(&bundled_contract)).ok();
    let contract_raw = cli
        .contract
        .clone()
        .or_else(|| std::env::var("SHADE_TREE_GROUP_CONTRACT").ok())
        .unwrap_or(bundled_contract);
    let contract = Address::from_str(first_contract(&contract_raw))
        .map_err(|_| "staking contract is not a 20-byte Ethereum address".to_string())?;
    let rpc_url = cli
        .rpc_url
        .clone()
        .or_else(|| std::env::var("SHADE_TREE_RPC_URL").ok())
        .unwrap_or(bundled_rpc);
    let bond_override = cli
        .bond
        .clone()
        .or_else(|| std::env::var("SHADE_TREE_BOND").ok())
        .map(|value| parse_u256(&value, "bond"))
        .transpose()?;
    let expected_chain_id = expected_chain_id(
        bundled_chain_id,
        bundled_address == Some(contract),
        &rpc_url,
    )?;
    Ok(Registration {
        registration: member::Registration {
            identity_commitment,
            leaf,
            limit,
            expected_bond: bond_override,
        },
        set: member::StakingSet {
            contract,
            rpc_url,
            expected_chain_id,
        },
    })
}

pub(crate) fn key_file(path: &Path) -> Result<String, String> {
    let metadata =
        fs::metadata(path).map_err(|e| format!("read funding key {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("funding key {} is not a file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "funding key {} must be owner-only (chmod 600; current mode {mode:o})",
                path.display()
            ));
        }
    }
    fs::read_to_string(path)
        .map(|value| value.trim().to_string())
        .map_err(|e| format!("read funding key {}: {e}", path.display()))
}

/// The chain a staking command must find behind its RPC.
///
/// `SHADENET_CHAIN_ID` wins. Without it the network record's chain is expected, also when
/// `--contract` names a set the record does not: that case used to carry no expectation, so the
/// command signed for whatever chain the RPC reported. One chain the record does not name
/// stays usable without the variable: a set of one's own on a local development chain.
pub(crate) fn expected_chain_id(
    record_chain_id: Option<u64>,
    contract_is_the_records: bool,
    rpc_url: &str,
) -> Result<Option<u64>, String> {
    expected_chain_id_from(
        std::env::var("SHADE_TREE_CHAIN_ID").ok().as_deref(),
        record_chain_id,
        contract_is_the_records,
        // A loopback RPC that does not answer is no development chain; the command's own
        // chain check reports it as unreachable a moment later.
        || {
            http_rpc(rpc_url)
                .and_then(|mut rpc| member::is_dev_chain(rpc_url, &mut rpc))
                .unwrap_or(false)
        },
    )
}

/// [`expected_chain_id`] over its inputs. `dev_chain` is asked only for a contract that is not
/// the record's, with no chain named.
fn expected_chain_id_from(
    named: Option<&str>,
    record_chain_id: Option<u64>,
    contract_is_the_records: bool,
    dev_chain: impl FnOnce() -> bool,
) -> Result<Option<u64>, String> {
    if let Some(value) = named.filter(|value| !value.trim().is_empty()) {
        return value
            .parse::<u64>()
            .ok()
            .filter(|chain_id| *chain_id > 0)
            .map(Some)
            .ok_or_else(|| "SHADENET_CHAIN_ID must be a positive integer".to_string());
    }
    if !contract_is_the_records && dev_chain() {
        return Ok(Some(member::DEV_CHAIN_ID));
    }
    Ok(record_chain_id)
}

/// The wallet an explicit key names: `--key-file` or `SHADENET_REGISTER_KEY`. `None` means no
/// key was given: [`dev_wallet`] or the funding wallet pays.
fn wallet_for(cli: &CliOptions) -> Result<Option<Wallet>, String> {
    let key = Zeroizing::new(if let Some(path) = &cli.key_file {
        key_file(path)?
    } else if let Some(key) = shadenet::env::var("REGISTER_KEY")? {
        if key.trim().is_empty() {
            return Err("SHADENET_REGISTER_KEY is empty".into());
        }
        key
    } else {
        return Ok(None);
    });
    Wallet::from_hex(&key).map(Some)
}

/// The public Anvil key, for a local development chain and nothing else: a loopback RPC that
/// reports chain id 31337. The host alone used to select it, and a node of one's own for
/// mainnet or Sepolia is on 127.0.0.1 too; there `None` hands the stake to the funding wallet.
/// A remote RPC is never asked.
fn dev_wallet<R: member::Rpc>(
    set: &mut member::StakingSet,
    rpc: &mut R,
) -> Result<Option<Wallet>, String> {
    if !member::is_dev_chain(&set.rpc_url, rpc)? {
        return Ok(None);
    }
    if let Some(expected) = set
        .expected_chain_id
        .filter(|id| *id != member::DEV_CHAIN_ID)
    {
        return Err(format!(
            "staking RPC chainId {} does not match configured chainId {expected}; refusing the development key",
            member::DEV_CHAIN_ID
        ));
    }
    // Registration checks this chain again before signing, even for a legacy set without one.
    set.expected_chain_id = Some(member::DEV_CHAIN_ID);
    Wallet::from_hex(ANVIL_KEY_0).map(Some)
}

/// Where the funding wallet's key lives: `--funding-key`, else next to the identity file (when
/// that directory does not belong to a different network's managed state), else the network's
/// config directory.
fn funding_key_path(cli: &CliOptions) -> Result<PathBuf, String> {
    funding_key_path_with(
        cli,
        &crate::selected_network_name()?,
        crate::config_file::default_dir().as_deref(),
    )
}

fn funding_key_path_with(
    cli: &CliOptions,
    network: &str,
    base: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = &cli.funding_key {
        return Ok(path.clone());
    }
    if network != shadenet::profile::DEFAULT_NETWORK {
        let base = base.ok_or("no config directory; pass --funding-key")?;
        return Ok(shadenet::state_paths::resolve_config_dir(base, network)?.join(FUNDING_KEY_FILE));
    }
    if let Some(identity) = &cli.identity {
        let dir = identity
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if !crate::network_state::is_other_network_config_dir(base, &dir, network)? {
            return Ok(dir.join(FUNDING_KEY_FILE));
        }
    }
    crate::network_state::default_funding_key_path_for_network(network)
}

/// Load the funding wallet at `path`, or create it owner-only. The second value says whether it
/// was created by this call. The key is never printed; only the address is.
fn load_or_create_funding_wallet(path: &Path) -> Result<(Wallet, bool), String> {
    if path.exists() {
        let key = Zeroizing::new(key_file(path)?);
        return Wallet::from_hex(&key)
            .map(|wallet| (wallet, false))
            .map_err(|error| format!("funding wallet {}: {error}", path.display()));
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let (wallet, secret) = Wallet::generate()?;
    let mut file = crate::enroll::private_open(path)?;
    let written = file
        .write_all(secret.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(path);
        return Err(format!("write {}: {error}", path.display()));
    }
    Ok((wallet, true))
}

fn funding_poll() -> Duration {
    Duration::from_millis(
        shadenet::env::var_lenient("FUNDING_POLL_MS")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_FUNDING_POLL_MS),
    )
}

fn wait_timeout(cli: &CliOptions) -> Result<Duration, String> {
    cli.wait_timeout
        .as_deref()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| "--wait-timeout must be a number of seconds".to_string())
        })
        .transpose()
        .map(|secs| Duration::from_secs(secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS)))
}

/// `wei` rounded up to the next multiple of `SEND_GRANULARITY_WEI`, so the figure a person
/// copies into a wallet is short and always covers the quote.
fn round_up_to_send(wei: &U256) -> U256 {
    let unit = U256::from(SEND_GRANULARITY_WEI);
    let unit_big = unit.as_biguint();
    let rounded = ((wei.as_biguint() + unit_big - 1u32) / unit_big) * unit_big;
    U256::from_big_endian(&rounded.to_bytes_be()).unwrap_or_else(|| wei.clone())
}

fn eth(wei: &U256, chain_id: u64) -> String {
    crate::live::format_bond(&wei.to_string(), chain_id)
}

/// Why the funding path stopped without a funded wallet.
enum FundingStop {
    /// The deadline passed; the wallet still holds less than the quote (exit 4).
    NotFunded(String),
    /// The first quote failed, or the RPC kept failing until the deadline (exit 1).
    Rpc(String),
}

/// The funding path: quote the registration for the funding wallet, print the address and the
/// amount, and poll the balance until it covers the quote or the deadline passes. An RPC error
/// after the first quote is retried on the next poll, so a flaky endpoint does not lose the
/// wait; the first quote failing is reported at once.
fn wait_for_funding(
    rpc: &mut HttpRpc,
    registration: &Registration,
    wallet: &Wallet,
    key_path: &Path,
    created: bool,
    timeout: Duration,
) -> Result<Option<FundingQuote>, FundingStop> {
    let set = &registration.set;
    let reg = &registration.registration;
    let started = Instant::now();
    let poll = funding_poll();
    let mut last_report: Option<(U256, U256)> = None;
    loop {
        let quote = match member::funding_quote(rpc, set, reg, wallet.address) {
            Ok(Funding::AlreadyActive) => return Ok(None),
            Ok(Funding::Quote(quote)) => quote,
            Err(error) if last_report.is_some() && started.elapsed() < timeout => {
                eprintln!(
                    "  rpc: {error}; checking again in {} s",
                    poll.as_secs().max(1)
                );
                std::thread::sleep(poll);
                continue;
            }
            Err(error) => return Err(FundingStop::Rpc(error)),
        };
        let chain = quote.chain_id;
        if last_report.is_none() {
            println!(
                "No funded key was given (--key-file / SHADENET_REGISTER_KEY), so this machine's funding wallet pays:"
            );
            println!(
                "  wallet:   {}  ({}; owner-only; keep it, it holds the gas money)",
                key_path.display(),
                if created { "created now" } else { "existing" }
            );
            println!("  address:  {}", wallet.address);
            println!(
                "  bond:     {} (tier {})",
                eth(&quote.bond, chain),
                reg.limit
            );
            println!(
                "  gas:      up to {} reserved ({} gas at the current fee, rounded up to a 0.002 ETH x 2^k step)",
                eth(&quote.gas_reserve, chain),
                member::REGISTER_GAS_CEILING
            );
            println!("  balance:  {}", eth(&quote.balance, chain));
        }
        if quote.is_funded() {
            println!(
                "funded: {} covers the bond and gas reserve; staking.",
                eth(&quote.balance, chain)
            );
            return Ok(Some(quote));
        }
        let shortfall = quote.shortfall();
        let report = (quote.balance.clone(), shortfall.clone());
        if last_report.as_ref() != Some(&report) {
            let send = round_up_to_send(&shortfall);
            println!();
            println!(
                "Send {} to {} ({}).",
                eth(&send, chain),
                wallet.address,
                chain_label(chain)
            );
            if last_report.is_none() {
                println!("{FUNDING_PRIVACY}");
                if timeout.is_zero() {
                    println!("Not waiting (--wait-timeout 0); run the same command again once it has arrived.");
                } else {
                    println!(
                        "Waiting for it: checking every {} s, for up to {} s. Ctrl-C stops; the same command resumes.",
                        poll.as_secs().max(1),
                        timeout.as_secs()
                    );
                }
            } else {
                println!(
                    "  balance {}, {} still needed",
                    eth(&quote.balance, chain),
                    eth(&shortfall, chain)
                );
            }
            let _ = io::stdout().flush();
            last_report = Some(report);
        }
        if started.elapsed() >= timeout {
            return Err(FundingStop::NotFunded(format!(
                "funding wallet {} holds {}, {} short of the {} this registration needs; send the rest and run the same command again",
                wallet.address,
                eth(&quote.balance, chain),
                eth(&shortfall, chain),
                eth(&quote.required, chain)
            )));
        }
        std::thread::sleep(poll);
    }
}

/// Printed once with the first amount to send: the funding hop is the one on-chain link between
/// a wallet and a membership, and only the sender can break it (docs/PAYMENTS.md, Layer 0).
const FUNDING_PRIVACY: &str = "\
Privacy: this address, the amount and the stake are public on chain, so the wallet that sends
it is linked to this membership (not to its use; requests carry an RLN proof that hides which
member sent them). To keep your main wallet out of it, send from a fresh address funded
through a large shared pool (Railgun, Privacy Pools, a CEX withdrawal), and send exactly this
amount.";

/// Printed after a stake from the funding wallet: what is left is the unspent gas reserve.
fn leftover_note(rpc: &mut HttpRpc, wallet: &Wallet, block: &U256, key_path: &Path, chain_id: u64) {
    // Read at the stake's block: on 2026-10-20 `latest` came from a replica one block behind and
    // reported the whole deposit as left over. A replica that lacks the block errors; retry briefly.
    let mut left = None;
    for attempt in 0..5 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(2));
        }
        if let Ok(balance) = member::balance_at(rpc, wallet.address, block) {
            left = Some(balance);
            break;
        }
    }
    let Some(left) = left else {
        return;
    };
    if left.is_zero() {
        return;
    }
    println!(
        "  leftover: {} stays in {} (the unspent gas reserve).",
        eth(&left, chain_id),
        key_path.display()
    );
    println!("            It is tied to this stake on chain: keep it for a later top-up, or send it to a");
    println!("            fresh address, not back to the wallet that funded it.");
}

fn chain_label(chain_id: u64) -> &'static str {
    match chain_id {
        1 => "Ethereum mainnet",
        11_155_111 => "Sepolia",
        17_000 => "Holesky",
        _ => "this chain",
    }
}

pub(crate) fn rpc_timeout_ms() -> u64 {
    std::env::var("SHADE_TREE_RPC_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_RPC_TIMEOUT_MS)
}

pub(crate) fn receipt_timeout_ms() -> u64 {
    std::env::var("SHADE_TREE_TX_RECEIPT_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_RECEIPT_TIMEOUT_MS)
}

pub(crate) fn send_options() -> member::SendOptions {
    member::SendOptions {
        receipt_timeout: Duration::from_millis(receipt_timeout_ms()),
        ..member::SendOptions::default()
    }
}

pub(crate) fn http_rpc(url: &str) -> Result<HttpRpc, String> {
    HttpRpc::new(url, Duration::from_millis(rpc_timeout_ms()))
}

fn matches_profile(set: &member::StakingSet, profile: &shadenet::PublicProfile) -> bool {
    Some(profile.chain_id) == set.expected_chain_id
        && Address::from_str(first_contract(&profile.contract)).ok() == Some(set.contract)
}

pub fn cmd_register_member(args: &[String]) -> ExitCode {
    let cli = match parse_args(args) {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("register-member: {error}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    let mut registration = match resolve_registration(&cli) {
        Ok(registration) => registration,
        Err(error) => {
            eprintln!("register-member: {error}");
            return ExitCode::from(2);
        }
    };
    let target_network = match crate::selected_network_name() {
        Ok(name) => name,
        Err(error) => {
            eprintln!("register-member: {error}");
            return ExitCode::from(2);
        }
    };
    let mut rpc = match http_rpc(&registration.set.rpc_url) {
        Ok(rpc) => rpc,
        Err(error) => {
            eprintln!("register-member: {error}");
            return ExitCode::from(1);
        }
    };
    let set = &mut registration.set;
    let reg = &registration.registration;
    let mut explicit = None;
    let mut failure = 2;
    let reservation = crate::network_state::reserve_commitment_for_network(
        &target_network,
        &reg.identity_commitment.to_string(),
        &reg.leaf.to_string(),
        &set.contract.to_string(),
        |recovery| {
            if recovery {
                let profile = shadenet::Network::bundled(shadenet::profile::DEFAULT_NETWORK)
                    .and_then(|n| n.public_profile())
                    .map_err(|e| e.to_string())?;
                if !matches_profile(set, &profile) {
                    return Err(
                        "shared cursor recovery requires the bundled Sepolia chain and contract"
                            .into(),
                    );
                }
                if !member::leaf_is_active(&mut rpc, set, &reg.leaf)? {
                    return Err("shared cursor without a reservation: member is not active on Sepolia; check shadenet member-status".into());
                }
            } else {
                // An invalid signer must not disclose registration intent to a public RPC.
                explicit = wallet_for(&cli)?;
                if cli.contract.is_some()
                    || std::env::var_os("SHADE_TREE_GROUP_CONTRACT").is_some()
                    || std::env::var_os("SHADE_TREE_CHAIN_ID").is_some()
                {
                    set.expected_chain_id =
                        Some(member::check_chain(&mut rpc, set).inspect_err(|_| failure = 1)?);
                }
            }
            Ok(set.expected_chain_id)
        },
    );
    match reservation {
        Ok(true) => {
            println!("member is already staked; nothing to do.");
            return ExitCode::SUCCESS;
        }
        Ok(false) => (),
        Err(error) => {
            eprintln!("register-member: {error}");
            return ExitCode::from(failure);
        }
    }
    // No key: a loopback RPC is asked for its chain id, and only chain 31337 gets the Anvil key.
    let explicit = match explicit {
        Some(wallet) => Some(wallet),
        None => {
            match http_rpc(&registration.set.rpc_url)
                .and_then(|mut rpc| dev_wallet(&mut registration.set, &mut rpc))
            {
                Ok(wallet) => wallet,
                Err(error) => {
                    eprintln!("register-member: {error}");
                    return ExitCode::from(1);
                }
            }
        }
    };
    let timeout = match wait_timeout(&cli) {
        Ok(timeout) => timeout,
        Err(error) => {
            eprintln!("register-member: {error}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    // Never select the profile's wallet implicitly for an unrelated deployment.
    let funding = match &explicit {
        Some(_) => None,
        None => {
            if cli.funding_key.is_none()
                && !crate::default_public_profile()
                    .is_ok_and(|profile| matches_profile(&registration.set, &profile))
            {
                eprintln!("register-member: overridden chain or contract requires an explicit --funding-key or signing key");
                return ExitCode::from(2);
            }
            let path = match funding_key_path(&cli) {
                Ok(path) => path,
                Err(error) => {
                    eprintln!("register-member: {error}");
                    return ExitCode::from(2);
                }
            };
            match load_or_create_funding_wallet(&path) {
                Ok((wallet, created)) => Some((wallet, path, created)),
                Err(error) => {
                    eprintln!("register-member: {error}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let mut funded_from: Option<(PathBuf, u64)> = None;
    let wallet = match (explicit, funding) {
        (Some(wallet), _) => wallet,
        (None, Some((wallet, path, created))) => {
            match wait_for_funding(&mut rpc, &registration, &wallet, &path, created, timeout) {
                Ok(Some(quote)) => {
                    funded_from = Some((path, quote.chain_id));
                    wallet
                }
                Ok(None) => {
                    println!("member is already staked; nothing to do.");
                    return ExitCode::SUCCESS;
                }
                Err(FundingStop::NotFunded(error)) => {
                    eprintln!("register-member: {error}");
                    return ExitCode::from(EXIT_NOT_FUNDED);
                }
                Err(FundingStop::Rpc(error)) => {
                    eprintln!("register-member: {error}");
                    return ExitCode::from(1);
                }
            }
        }
        (None, None) => unreachable!("a missing key always resolves to a funding wallet"),
    };
    let reg = &registration.registration;
    println!(
        "registerIdentity({}, {})",
        reg.identity_commitment, reg.limit
    );
    println!("  leaf:     {}", reg.leaf);
    println!("  contract: {}", registration.set.contract);
    println!("  rpc:      {}", rpc_label(&registration.set.rpc_url));
    println!("  from:     {}", wallet.address);
    let result = member::register(
        &mut rpc,
        &registration.set,
        reg,
        &wallet,
        send_options(),
        &mut |progress| match progress {
            Progress::Bond { wei } => {
                println!("  limit:    {}", reg.limit);
                println!("  bond:     {wei} wei");
            }
            Progress::Broadcast { hash } => {
                println!("  tx:       {hash}  (waiting for confirmation...)")
            }
            Progress::Proving => {}
        },
    );
    match result {
        Ok(RegisterOutcome::AlreadyActive) => {
            println!("member is already staked; nothing to do.");
            ExitCode::SUCCESS
        }
        Ok(RegisterOutcome::Mined(mined)) => {
            println!("  mined:    {} in block {}; member staked. Public admission begins after this block reaches finality.", mined.hash, mined.block);
            if let Some((path, chain_id)) = &funded_from {
                leftover_note(&mut rpc, &wallet, &mined.block, path, *chain_id);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("register-member failed: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parser_accepts_safe_key_file_and_both_contract_spellings() {
        let one = parse_args(&[
            "123".into(),
            "--limit=32".into(),
            "--contract".into(),
            "0x1111111111111111111111111111111111111111".into(),
            "--key-file=wallet.key".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(one.commitment.as_deref(), Some("123"));
        assert_eq!(one.limit.as_deref(), Some("32"));
        assert_eq!(one.key_file, Some(PathBuf::from("wallet.key")));
        assert!(parse_args(&["123".into(), "456".into()]).is_err());
        assert!(parse_args(&["123".into(), "--register-key=secret".into()]).is_err());
        assert!(parse_args(&["123".into(), "--identity=identity.json".into()]).is_err());
    }

    #[test]
    fn parser_takes_funding_wallet_flags_once() {
        let parsed = parse_args(&[
            "--identity".into(),
            "identity.json".into(),
            "--funding-key=/tmp/f.key".into(),
            "--wait-timeout".into(),
            "0".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(parsed.funding_key, Some(PathBuf::from("/tmp/f.key")));
        assert_eq!(parsed.wait_timeout.as_deref(), Some("0"));
        assert_eq!(wait_timeout(&parsed).unwrap(), Duration::ZERO);
        assert_eq!(
            wait_timeout(&CliOptions::default()).unwrap(),
            Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS)
        );
        assert!(wait_timeout(&CliOptions {
            wait_timeout: Some("soon".into()),
            ..CliOptions::default()
        })
        .is_err());
        assert!(parse_args(&["--funding-key=a".into(), "--funding-key=b".into()]).is_err());
    }

    #[test]
    fn funding_key_sits_next_to_the_identity_unless_told_otherwise() {
        let base = std::env::temp_dir().join("managed");
        let external = CliOptions {
            identity: Some(std::env::temp_dir().join("outside/identity.json")),
            ..Default::default()
        };
        assert_eq!(
            funding_key_path_with(&external, "staging", Some(&base)).unwrap(),
            base.join("networks/staging/funding.key")
        );
        let beside = funding_key_path_with(
            &CliOptions {
                identity: Some(std::env::temp_dir().join("identity.json")),
                ..CliOptions::default()
            },
            "sepolia",
            None,
        )
        .unwrap();
        assert_eq!(beside, std::env::temp_dir().join("funding.key"));
        let explicit = funding_key_path_with(
            &CliOptions {
                identity: Some(std::env::temp_dir().join("identity.json")),
                funding_key: Some(PathBuf::from("/elsewhere/gas.key")),
                ..CliOptions::default()
            },
            "sepolia",
            None,
        )
        .unwrap();
        assert_eq!(explicit, PathBuf::from("/elsewhere/gas.key"));
        let bare = funding_key_path_with(
            &CliOptions {
                identity: Some(PathBuf::from("identity.json")),
                ..CliOptions::default()
            },
            "sepolia",
            None,
        )
        .unwrap();
        assert_eq!(bare, PathBuf::from("./funding.key"));
    }

    /// An RPC that answers `eth_chainId` and counts how often it was asked.
    struct ChainRpc(&'static str, usize);

    impl member::Rpc for ChainRpc {
        fn call(&mut self, method: &str, _params: Value) -> Result<Value, String> {
            assert_eq!(method, "eth_chainId");
            self.1 += 1;
            Ok(json!(self.0))
        }
    }

    #[test]
    fn missing_key_means_the_funding_wallet_pays_except_on_a_development_chain() {
        // No key given: `None` from both is the funding wallet.
        assert!(wallet_for(&CliOptions::default()).unwrap().is_none());
        let mut set = member::StakingSet {
            rpc_url: "http://127.0.0.1:8545".into(),
            contract: Address([0; 20]),
            expected_chain_id: None,
        };
        let anvil = Wallet::from_hex(ANVIL_KEY_0).unwrap().address;
        // A local Anvil: the public development key, as before.
        let mut rpc = ChainRpc("0x7a69", 0);
        assert_eq!(
            dev_wallet(&mut set, &mut rpc).unwrap().unwrap().address,
            anvil
        );
        assert_eq!(set.expected_chain_id, Some(member::DEV_CHAIN_ID));
        // A named chain stays authoritative when a local RPC reports Anvil.
        for expected in [1, 11_155_111] {
            set.expected_chain_id = Some(expected);
            assert!(dev_wallet(&mut set, &mut ChainRpc("0x7a69", 0)).is_err());
            assert_eq!(set.expected_chain_id, Some(expected));
        }
        set.expected_chain_id = None;
        // A node of one's own on loopback for mainnet, Sepolia or Holesky: the funding wallet.
        for chain in ["0x1", "0xaa36a7", "0x4268"] {
            let mut rpc = ChainRpc(chain, 0);
            assert!(dev_wallet(&mut set, &mut rpc).unwrap().is_none(), "{chain}");
            assert_eq!(rpc.1, 1);
        }
        // A remote RPC is never asked, whatever it would claim.
        let mut remote = ChainRpc("0x7a69", 0);
        set.rpc_url = "https://rpc.sepolia.example".into();
        assert!(dev_wallet(&mut set, &mut remote).unwrap().is_none());
        assert_eq!(remote.1, 0);
        // An answer that is no chain id stops the command; it does not fall through to a key.
        set.rpc_url = "http://127.0.0.1:8545".into();
        assert!(dev_wallet(&mut set, &mut ChainRpc("anvil", 0)).is_err());
    }

    #[test]
    fn a_contract_override_keeps_the_records_chain_unless_it_is_a_development_chain() {
        let sepolia = Some(11_155_111);
        let never = || -> bool { panic!("the RPC is not asked") };
        // The record's own set: its chain, as before.
        assert_eq!(
            expected_chain_id_from(None, sepolia, true, never).unwrap(),
            sepolia
        );
        // Another set used to carry no expectation; now the record's chain is expected.
        assert_eq!(
            expected_chain_id_from(None, sepolia, false, || false).unwrap(),
            sepolia
        );
        assert_eq!(
            expected_chain_id_from(Some(" "), sepolia, false, || false).unwrap(),
            sepolia
        );
        // A set of one's own on a local development chain is pinned to that chain.
        assert_eq!(
            expected_chain_id_from(None, sepolia, false, || true).unwrap(),
            Some(member::DEV_CHAIN_ID)
        );
        // SHADENET_CHAIN_ID names another chain and wins, for either kind of set.
        for own in [true, false] {
            assert_eq!(
                expected_chain_id_from(Some("1"), sepolia, own, never).unwrap(),
                Some(1)
            );
        }
        for bad in ["0", "-1", "0x1", "mainnet", "1 "] {
            assert!(
                expected_chain_id_from(Some(bad), sepolia, true, never)
                    .unwrap_err()
                    .contains("SHADENET_CHAIN_ID"),
                "{bad}"
            );
        }
    }

    #[test]
    fn funding_wallet_is_created_owner_only_once_and_reused() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "shadenet-funding-wallet-{}-{nonce}",
            std::process::id()
        ));
        let path = dir.join("nested").join(FUNDING_KEY_FILE);
        let (first, created) = load_or_create_funding_wallet(&path).unwrap();
        assert!(created);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let stored = fs::read_to_string(&path).unwrap();
        assert_eq!(
            stored.trim().len(),
            66,
            "0x + 32 bytes of hex, newline-terminated"
        );
        assert_eq!(Wallet::from_hex(&stored).unwrap().address, first.address);
        let (second, created_again) = load_or_create_funding_wallet(&path).unwrap();
        assert!(!created_again);
        assert_eq!(second.address, first.address);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create_funding_wallet(&path)
                .unwrap_err()
                .contains("chmod 600"));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn send_amounts_round_up_to_a_tenth_of_a_milliether() {
        let unit = U256::from(SEND_GRANULARITY_WEI);
        assert_eq!(round_up_to_send(&U256::zero()), U256::zero());
        assert_eq!(round_up_to_send(&U256::from(1)), unit);
        assert_eq!(round_up_to_send(&unit), unit);
        // A sum that already sits on the grid (0.0148 ETH) is unchanged.
        let exact = U256::from(14_800_000_000_000_000);
        assert_eq!(round_up_to_send(&exact), exact);
        assert_eq!(
            round_up_to_send(&U256::from(14_800_000_000_000_001)),
            U256::from(14_900_000_000_000_000)
        );
        assert_eq!(
            eth(
                &round_up_to_send(&U256::from(14_800_000_000_000_001)),
                11_155_111
            ),
            "0.0149 Sepolia ETH"
        );
    }

    #[test]
    fn bundled_profile_points_at_live_staked_root() {
        let (contract, rpc, default_limit, chain_id) = bundled_defaults().unwrap();
        assert!(Address::from_str(&contract).is_ok());
        assert!(rpc.starts_with("https://"));
        assert!((1..=u16::MAX as u64).contains(&default_limit));
        assert_eq!(chain_id, Some(11_155_111));
        assert!(!rpc_label(&rpc).contains('?'));
    }

    #[test]
    fn registration_default_limit_comes_from_the_bundled_staked_root() {
        // 3 is neither the bundled default nor the legacy fallback (8), so only a value read
        // from the record's field can produce it.
        let mut deployment: Value = serde_json::from_str(crate::DEFAULT_DEPLOYMENT).unwrap();
        deployment["admission"]["roots"]["staked"]["defaultLimit"] = json!(3);
        let parsed = crate::parse_bundled_deployment(&deployment.to_string()).unwrap();
        let (_, _, limit, _) = registration_defaults_from(parsed).unwrap();
        assert_eq!(limit, 3);
    }

    #[test]
    fn bad_key_error_never_echoes_secret() {
        let bad = "super-secret-not-a-key";
        let error = Wallet::from_hex(bad).err().unwrap();
        assert!(!error.contains(bad));
        assert!(error.contains("value not shown"));
    }

    #[test]
    fn key_files_must_be_owner_only() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "shadenet-register-key-{}-{nonce}",
            std::process::id()
        ));
        fs::write(&path, ANVIL_KEY_0).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(key_file(&path).unwrap_err().contains("chmod 600"));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(key_file(&path).unwrap(), ANVIL_KEY_0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn identity_input_verifies_leaf_and_tier_before_network_use() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "shadenet-register-identity-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.json");
        let material =
            shadenet_rln::identity::derive_identity(&format!("0x{}", "5a".repeat(32)), 1).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&json!({
                "identitySecret": material.identity_secret,
                "leaf": material.leaf,
                "limit": material.limit,
            }))
            .unwrap(),
        )
        .unwrap();
        let cli = CliOptions {
            identity: Some(path.clone()),
            ..CliOptions::default()
        };
        let registration = resolve_registration(&cli).unwrap();
        assert_eq!(registration.registration.limit, 1);
        assert_eq!(registration.registration.leaf.to_string(), material.leaf);
        let mut wrong: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        wrong["leaf"] = json!("1");
        fs::write(&path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert!(resolve_registration(&cli)
            .unwrap_err()
            .contains("does not match"));
        fs::remove_dir_all(dir).unwrap();
    }
}
