//! Loopback-only session acceptance adapter. No Tor bootstrap or external dials.
#[cfg(not(feature = "live"))]
fn main() {}

#[cfg(feature = "live")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    live::run()
}

#[cfg(feature = "live")]
mod live {
    use serde_json::json;
    use shadenet::{
        isolation::CircuitIsolation,
        proxy,
        transport::{self, BoxStream, DialFuture, Dialer, Gateway},
        Client, Config, Discovery, Members,
    };
    use std::{
        collections::HashMap,
        env,
        fs::File,
        io::Write,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Duration,
    };

    #[derive(Clone)]
    struct LoopbackOnionDialer {
        onion: String,
        target: SocketAddr,
        token: CircuitIsolation,
        log: Option<Arc<Mutex<File>>>,
    }

    impl Dialer for LoopbackOnionDialer {
        fn dial<'a>(&'a self, gateway: &'a Gateway) -> DialFuture<'a> {
            Box::pin(async move {
                if !matches!(gateway, Gateway::Onion { onion, .. } if onion.trim_end_matches(".onion") == self.onion)
                {
                    return Err("unexpected gateway".into());
                }
                if let Some(log) = &self.log {
                    let row = json!({"gateway":gateway.label(), "isolation_token":format!("{:?}",self.token)});
                    writeln!(log.lock().unwrap(), "{row}").map_err(|e| e.to_string())?;
                }
                let stream = tokio::net::TcpStream::connect(self.target)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Box::pin(stream) as BoxStream)
            })
        }
        fn isolated(&self) -> Arc<dyn Dialer> {
            self.isolated_with(CircuitIsolation::new())
        }
        fn isolated_with(&self, token: CircuitIsolation) -> Arc<dyn Dialer> {
            Arc::new(Self {
                token,
                ..self.clone()
            })
        }
        fn successful_bootstraps(&self) -> usize {
            // Loopback never bootstraps Tor, so /status reports tor_ready: false.
            0
        }
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let mut args = env::args().skip(1);
        let mut opts = HashMap::new();
        while let Some(key) = args.next() {
            let value = match key.as_str() {
                "--preopen" | "--circuit-per-tunnel" | "--fixture" => String::new(),
                "--onion" | "--tcp-target" | "--listen" | "--token" | "--identity"
                | "--members" | "--slot-dir" | "--limit" | "--epoch" | "--max-setups"
                | "--max-tunnels" | "--prover-workers" | "--isolation-log" => {
                    args.next().ok_or("missing argument")?
                }
                _ => return Err(format!("unknown flag {key}").into()),
            };
            opts.insert(key, value);
        }
        let required = |key: &str| opts.get(key).ok_or_else(|| format!("missing {key}"));
        let limit = opts.get("--limit").map(|s| s.parse()).transpose()?;
        if opts.contains_key("--fixture") {
            let id = shadenet_rln::identity::derive_identity(
                "23456789012345678901",
                limit.unwrap_or(10),
            )?;
            println!(
                "{}",
                json!({"identitySecret":id.identity_secret,"leaf":id.leaf,"limit":id.limit})
            );
            return Ok(());
        }
        if let Some(dir) = opts.get("--slot-dir") {
            env::set_var("SHADE_TREE_SLOT_STATE_DIR", dir);
        }
        let target: SocketAddr = required("--tcp-target")?.parse()?;
        if !target.ip().is_loopback() {
            return Err("loopback target required".into());
        }
        let onion = required("--onion")?.trim_end_matches(".onion").to_owned();
        let workers = opts
            .get("--prover-workers")
            .map_or("2", String::as_str)
            .parse()?;
        let config = Config::builder()
            .identity_file(required("--identity")?)
            .members(Members::File(required("--members")?.into()))
            .discovery(Discovery::Onions(vec![format!("{onion}.onion")]))
            .session_tickets(true)
            .circuit_per_tunnel(opts.contains_key("--circuit-per-tunnel"))
            .epoch(opts.get("--epoch").map(|s| s.parse()).transpose()?)
            .limit(limit)
            .prover_workers(workers)
            .build()?;
        let dialer = LoopbackOnionDialer {
            onion,
            target,
            token: CircuitIsolation::new(),
            log: opts
                .get("--isolation-log")
                .map(File::create)
                .transpose()?
                .map(|file| Arc::new(Mutex::new(file))),
        };
        let transport = transport::Client::with_components(
            Arc::new(dialer),
            Arc::new(transport::BlockingProver::new(workers)),
        );
        let mut settings = proxy::ProxyConfig::new(
            opts.get("--listen").map_or("127.0.0.1:0", String::as_str),
            required("--token")?,
        );
        if let Some(n) = opts.get("--max-tunnels") {
            settings.max_tunnels = n.parse()?;
        }
        if let Some(n) = opts.get("--max-setups") {
            settings.max_setups = n.parse()?;
        }
        tokio::runtime::Runtime::new()?.block_on(async {
            let client = Arc::new(Client::with_transport(config, transport)?);
            let listener = proxy::bind(&settings).await?;
            let mut startup = if opts.contains_key("--preopen") {
                client.spawn_preopener(Duration::from_secs(600))
            } else {
                None
            };
            let preopen = startup.is_some();
            println!(
                "lunarproxy_session_harness listening on {}",
                listener.local_addr()?
            );
            // Status exposes slot use, not the live pool. Publish changes independently.
            let observer = client.clone();
            tokio::spawn(async move {
                let mut last = Vec::new();
                loop {
                    let books = observer.session_books();
                    if books != last {
                        println!("{}", json!({"session_books":books}));
                        // The summary exposes only the active book per gateway. After startup,
                        // await refills directly so we can report installation after the ACK.
                        if let Some(task) = startup.take() {
                            task.abort();
                            let _ = task.await;
                        }
                        if preopen && matches!(books.as_slice(), [(_, 2)]) {
                            match observer.preopen_book().await {
                                Ok(Some(_)) => println!(
                                    "{}",
                                    json!({"standby_installed":observer.session_books()})
                                ),
                                other => panic!("expected standby installation: {other:?}"),
                            }
                        }
                        last = books;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            proxy::serve(client, listener, settings).await?;
            Ok(())
        })
    }
}
