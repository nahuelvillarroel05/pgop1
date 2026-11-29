use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

const HEADER: usize = 4096;
const CAPTURE: usize = 256 * 1024;
const OUTPUT: usize = 8 * 1024 * 1024;
pub const EXTRACTOR: &str = "littrs-ruff-0.6.2/pgopcore-ir1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    pub bytes: usize,
    pub nodes: usize,
    pub depth: usize,
    pub unit_nodes: usize,
    pub output_bytes: usize,
    pub timeout_seconds: f64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    id: u64,
    sha: String,
    size: usize,
    budgets: Budgets,
}

fn bad() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid frame") }
fn frame(reader: &mut impl Read, cap: usize, expected: Option<usize>) -> io::Result<Option<Vec<u8>>> {
    let mut size = [0; 4];
    if reader.read(&mut size[..1])? == 0 { return Ok(None); }
    reader.read_exact(&mut size[1..])?;
    let n = u32::from_be_bytes(size) as usize;
    if n > cap || expected.is_some_and(|e| e != n) { return Err(bad()); }
    let mut data = vec![0; n];
    reader.read_exact(&mut data)?;
    Ok(Some(data))
}
struct Limited { bytes: Vec<u8>, cap: usize }
impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.cap - self.bytes.len() { return Err(bad()); }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn reply(out: &mut impl Write, value: &impl Serialize, cap: usize) -> io::Result<()> {
    let mut body = Limited {bytes: Vec::new(), cap};
    serde_json::to_writer(&mut body, value).map_err(|_| bad())?;
    out.write_all(&(body.bytes.len() as u32).to_be_bytes())?;
    out.write_all(&body.bytes)?;
    out.flush()
}
fn failure(out: &mut impl Write, id: u64, code: &str) -> io::Result<()> {
    reply(out, &serde_json::json!({"id":id,"version":1,"error":code}), HEADER)
}
pub fn serve(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut last = 0;
    loop {
        let header = match frame(&mut input, HEADER, None) {
            Ok(None) => return Ok(()),
            Ok(Some(h)) => h,
            Err(_) => return failure(&mut output, 0, "FRAMING"),
        };
        let Ok(req) = serde_json::from_slice::<Request>(&header) else { return failure(&mut output, 0, "HEADER"); };
        let b = &req.budgets;
        if req.version != 1 || req.id <= last || req.sha.len()!=64
            || !req.sha.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
            || !(1..=CAPTURE).contains(&b.bytes) || req.size>b.bytes || !(1..=50000).contains(&b.nodes)
            || !(1..=160).contains(&b.depth) || !(1..=12000).contains(&b.unit_nodes)
            || !(1..=64_000_000).contains(&b.output_bytes) || !(b.timeout_seconds>0.0 && b.timeout_seconds<=6.0) {
            return failure(&mut output, req.id, "METADATA");
        }
        let raw = match frame(&mut input, b.bytes, Some(req.size)) {
            Ok(Some(x)) => x,
            _ => return failure(&mut output, req.id, "BODY"),
        };
        if format!("{:x}", Sha256::digest(&raw)) != req.sha { return failure(&mut output, req.id, "HASH"); }
        last = req.id;
        match crate::syntax::extract(&raw, b) {
            Err(code) => failure(&mut output, req.id, code)?,
            Ok(rows) => {
                #[derive(Serialize)]
                struct Response<'a> { version:u8,id:u64,sha:&'a str,extractor:&'static str,rows:Vec<crate::syntax::Row> }
                let message=Response{version:1,id:req.id,sha:&req.sha,extractor:EXTRACTOR,rows};
                // Serialization is bounded before emitting the frame prefix.
                let mut body=Limited{bytes:Vec::new(),cap:OUTPUT.min(b.output_bytes)};
                if serde_json::to_writer(&mut body,&message).is_err() {
                    failure(&mut output, req.id, "OUTPUT_BUDGET")?;
                } else {
                    output.write_all(&(body.bytes.len() as u32).to_be_bytes())?;
                    output.write_all(&body.bytes)?;
                    output.flush()?;
                }
            }
        }
    }
}

