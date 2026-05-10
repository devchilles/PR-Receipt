fn main() {
    match warden::cli::main_entry() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("warden: {error:?}");
            std::process::exit(1);
        }
    }
}
