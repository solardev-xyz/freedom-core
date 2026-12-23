//! Offline driver for a test shell exercising public Railgun scan reads.
//! No endpoint URLs, sockets, profiles or keys. One JSON request per line,
//! followed by the shell's JSON-RPC answer. Exit on any unexpected effect.
//! Run with the decimal chain ID. For each {method, params} the shell
//! must check the emitted request against its own approved parameters,
//! supply one response, and read the result with its trust metadata.
//! The caller owns the test anchor and validates Ethereum data separately.
//! Send the literal line "end" to close. Time in the machine is virtual.

use std::io::{self, BufRead, Write};

use fc_chain::machine::{
    Answer, Bounds, Call, ChainConfig, Effect, Machine, QuorumConfig, ReadOptions, Request,
    RpcEndpoint, Success,
};
use serde_json::{Value, json};

const LIMIT: usize = 2 * 1024 * 1024;
const MAX_READS: usize = 1024;
const READER: &str = "fixture";

fn config(chain_id: u64, endpoint: &str) -> ChainConfig {
    ChainConfig {
        chain_id,
        display_name: "Local".into(),
        read_order: vec!["direct".into()],
        broadcast_order: Vec::new(),
        quorum: QuorumConfig::default(),
        rpc: vec![RpcEndpoint {
            endpoint: endpoint.into(),
            user_configured: false,
            provider: None,
        }],
        prover: None,
        myotis: false,
    }
}

fn read(chain_id: u64, method: &str, params: &Value) -> Option<Call> {
    let count = match method {
        "eth_getBlockByNumber" | "eth_call" => 2,
        "eth_getLogs" | "eth_getTransactionReceipt" => 1,
        _ => return None,
    };
    (params.as_array()?.len() == count).then(|| Call::Read {
        chain_id,
        method: method.into(),
        params: params.to_string(),
        options: ReadOptions {
            include_trust: true,
            background: true,
            ..ReadOptions::default()
        },
    })
}

struct Scan {
    machine: Machine,
    chain: u64,
    generation: u64,
}

struct Pending {
    call: u64,
    io: u64,
    body: String,
    max_bytes: usize,
}

impl Scan {
    fn new(chain: u64) -> Option<Self> {
        let mut machine = Machine::new(0, Bounds::default());
        let generation = *machine.configure(&[config(chain, READER)]).get(&chain)?;
        Some(Self {
            machine,
            chain,
            generation,
        })
    }

    fn start(&mut self, input: &Value) -> Option<Pending> {
        if input.as_object()?.len() != 2 {
            return None;
        }
        let method = input.get("method")?.as_str()?;
        let params = input.get("params")?;
        let read = read(self.chain, method, params)?;
        let call = self.machine.submit(read, Some(500));
        self.machine.poll();
        let mut effects = self.machine.take_effects().into_iter();
        let emitted = effects.next()?;
        if effects.next().is_some()
            || emitted.generation != Some(self.generation)
            || emitted.request != Some(call)
            || !self.machine.take_replies().is_empty()
        {
            return None;
        }
        let Effect::Request {
            id: io,
            request:
                Request::Rpc {
                    endpoint,
                    body,
                    max_bytes,
                    ..
                },
            ..
        } = emitted.effect
        else {
            return None;
        };
        if endpoint != READER || body.len() > LIMIT {
            return None;
        }
        Some(Pending {
            call,
            io,
            body,
            max_bytes,
        })
    }

    fn finish(&mut self, pending: Pending, bytes: Vec<u8>) -> Option<Value> {
        if bytes.len() > pending.max_bytes.min(LIMIT)
            || !self.machine.complete(
                pending.io,
                Answer::Rpc {
                    status: 200,
                    body: bytes,
                },
            )
        {
            return None;
        }
        self.machine.poll();
        let mut replies = self.machine.take_replies().into_iter();
        let reply = replies.next()?;
        if replies.next().is_some()
            || !self.machine.take_effects().is_empty()
            || reply.id != pending.call
            || reply.generation != self.generation
        {
            return None;
        }
        let Success::Read {
            result: Some(result),
            source: "direct",
            verified: false,
            trust: Some(trust),
        } = reply.result.ok()?
        else {
            return None;
        };
        let trust: Value = serde_json::from_str(&trust).ok()?;
        let result: Value = serde_json::from_str(&result).ok()?;
        if trust["level"] != "unverified" || result.is_null() {
            return None;
        }
        Some(
            json!({"result":result, "verified":false, "source":"direct", "generation":self.generation}),
        )
    }
}

fn line(reader: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut buffer = Vec::new();
    io::Read::take(reader, LIMIT as u64 + 1)
        .read_until(b'\n', &mut buffer)
        .ok()?;
    if buffer.len() > LIMIT || buffer.pop()? != b'\n' {
        return None;
    }
    Some(buffer)
}

fn run() -> Option<()> {
    let mut scan = Scan::new(std::env::args().nth(1)?.parse().ok()?)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    for n in 0..=MAX_READS {
        let command = line(&mut input)?;
        if command == b"end" {
            return Some(());
        }
        if n == MAX_READS {
            return None;
        }
        let pending = scan.start(&serde_json::from_slice(&command).ok()?)?;
        writeln!(output, "{}", pending.body).ok()?;
        output.flush().ok()?;
        let result = scan.finish(pending, line(&mut input)?)?;
        writeln!(output, "{result}").ok()?;
        output.flush().ok()?;
    }
    None
}

fn main() -> std::process::ExitCode {
    if run().is_some() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_chain::machine::{ChainError, Protocol};

    fn request() -> Value {
        json!({"method":"eth_getTransactionReceipt","params":[format!("0x{}", "f1".repeat(32))]})
    }

    fn reply() -> Vec<u8> {
        br#"{"jsonrpc":"2.0","id":1,"result":{"status":"0x1"}}"#.to_vec()
    }

    #[test]
    fn only_public_scan_methods_reach_the_shell() -> Result<(), &'static str> {
        let mut scan = Scan::new(1).ok_or("config")?;
        assert!(
            scan.start(&json!({"method":"eth_call","params":[]}))
                .is_none()
        );
        assert!(
            scan.start(&json!({"method":"eth_getLogs","params":[{}],"endpoint":"other"}))
                .is_none()
        );
        for method in [
            "eth_getBlockReceipts",
            "eth_sendRawTransaction",
            "eth_getBalance",
            "eth_getTransactionCount",
            "eth_sign",
            "ppoi_submit_transact_proof",
        ] {
            assert!(
                scan.start(&json!({"method":method,"params":["0x1"]}))
                    .is_none()
            );
        }
        assert!(scan.machine.take_effects().is_empty());
        let pending = scan.start(&request()).ok_or("request")?;
        let answer = scan.finish(pending, reply()).ok_or("answer")?;
        assert_eq!(answer["verified"], false);
        assert_eq!(answer["source"], "direct");
        assert_eq!(answer["result"]["status"], "0x1");
        Ok(())
    }

    #[test]
    fn only_a_complete_bounded_line_reaches_the_parser() {
        assert_eq!(line(&mut &b"end\n"[..]), Some(b"end".to_vec()));
        assert!(line(&mut &b"end"[..]).is_none());
        let mut too_big = vec![b'x'; LIMIT];
        too_big.push(b'\n');
        assert!(line(&mut &too_big[..]).is_none());
    }

    #[test]
    fn missing_receipts_dont_mean_no_spend() -> Result<(), &'static str> {
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"busy"}}"#,
            "incomplete",
        ] {
            let mut scan = Scan::new(1).ok_or("config")?;
            let pending = scan.start(&request()).ok_or("request")?;
            assert!(scan.finish(pending, body.as_bytes().to_vec()).is_none());
        }
        Ok(())
    }

    #[test]
    fn a_late_receipt_cannot_complete_a_cancelled_or_reconfigured_scan() -> Result<(), &'static str>
    {
        for reason in [
            Protocol::Cancelled,
            Protocol::Reconfigured,
            Protocol::Deadline,
        ] {
            let mut scan = Scan::new(1).ok_or("config")?;
            let pending = scan.start(&request()).ok_or("request")?;
            if reason == Protocol::Cancelled {
                assert!(scan.machine.cancel(pending.call));
            } else if reason == Protocol::Reconfigured {
                scan.machine.configure(&[config(1, "different")]);
            } else {
                while scan.machine.fire_next(10_000).is_some() {
                    scan.machine.poll();
                }
            }
            scan.machine.poll();
            let replies = scan.machine.take_replies();
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].result, Err(ChainError::Protocol(reason)));
            assert_eq!(replies[0].id, pending.call);
            assert_eq!(replies[0].generation, scan.generation);
            assert!(scan.finish(pending, reply()).is_none());
            scan.machine.poll();
            assert!(scan.machine.take_replies().is_empty());
        }
        Ok(())
    }
}
