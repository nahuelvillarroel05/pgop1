#![forbid(unsafe_code)]
mod protocol;
mod syntax;

fn main() -> std::io::Result<()> {
    protocol::serve(std::io::stdin().lock(), std::io::stdout().lock())
}
