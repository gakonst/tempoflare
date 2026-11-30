//! tl-ref: Tempo's precompiles (TIP-20 and TIP-403 by default; NEW's program
//! word selects TipFeeManager, TIP403Registry, NonceManager or
//! ValidatorConfig) behind the binary
//! protocol of docs/ARCHITECTURE.md, Oracle (v2) on stdin/stdout, so a driver written
//! in tempolang (tl0) uses the reference without linking Rust. One reply
//! frame per request frame; stdout is flushed after each reply.

use std::io::{BufReader, BufWriter, Write};

use tl_oracle::{full, proto};

fn main() {
    let mut server = proto::Server::new(full::load_full());
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut out = BufWriter::new(std::io::stdout().lock());
    loop {
        let req = match proto::read_frame(&mut input) {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                eprintln!("tl-ref: bad frame: {e}");
                std::process::exit(2);
            }
        };
        let rep = server.handle(&req);
        if proto::write_frame(&mut out, &rep).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
