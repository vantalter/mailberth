use clap::{Parser, Subcommand};
use minimaild::{
    Error, Result,
    admin::{self, Action},
    config::Config,
    storage::{Store, backup},
};
use std::{
    io::{self, BufRead, Read},
    path::PathBuf,
    process::ExitCode,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/minimaild/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Create private directories and a new database. Never overwrite.
    Init,
    /// Validate settings and the initialized database.
    CheckConfig,
    /// Run private administration and any configured inbound SMTP listeners.
    Serve,
    #[command(subcommand)]
    Domain(Domain),
    #[command(subcommand)]
    User(User),
    #[command(subcommand)]
    Alias(Alias),
    #[command(subcommand)]
    Backup(Backup),
    /// Replace offline database, retaining the previous copy.
    Restore {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, required = true)]
        offline: bool,
        #[arg(long, required = true)]
        confirm: bool,
    },
}
#[derive(Subcommand)]
enum Domain {
    Add {
        domain: String,
        #[arg(long)]
        relay: String,
    },
    List,
}
#[derive(Subcommand)]
enum User {
    Add {
        login: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Passwd {
        login: String,
        #[arg(long)]
        password_stdin: bool,
    },
    List,
    Disable {
        login: String,
    },
}
#[derive(Subcommand)]
enum Alias {
    Add {
        alias: String,
        login: String,
        #[arg(long)]
        allow_send: bool,
    },
}
#[derive(Subcommand)]
enum Backup {
    Create {
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        input: PathBuf,
    },
}

fn read_secret(stdin: bool) -> Result<Zeroizing<String>> {
    let mut secret = Zeroizing::new(String::new());
    if stdin {
        io::stdin().lock().take(1027).read_line(&mut secret)?;
        if secret.ends_with('\n') {
            secret.pop();
            if secret.ends_with('\r') {
                secret.pop();
            }
        }
    } else {
        *secret = rpassword::prompt_password("New password: ")?;
    }
    if secret.is_empty() || secret.len() > 1024 {
        return Err(Error::Invalid("password length must be 1 to 1024 bytes"));
    }
    Ok(secret)
}
fn run(cli: Cli) -> Result<u8> {
    if let Command::Backup(Backup::Verify { input }) = &cli.command {
        backup::verify(input)?;
        println!("verified");
        return Ok(0);
    }
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Init => Store::init(&config)?,
        Command::CheckConfig => Store::check(&config)?,
        Command::Serve => admin::serve(config)?,
        Command::Backup(Backup::Create { output }) => {
            backup::create(&config, &std::path::absolute(output)?)?
        }
        Command::Restore { input, .. } => {
            if let Some(path) = backup::restore(&config, &input)? {
                println!("Previous database retained at {}", path.display());
            }
        }
        command => {
            let mut password = Zeroizing::new(String::new());
            let action = match command {
                Command::Domain(Domain::Add { domain, relay }) => {
                    Action::AddDomain { domain, relay }
                }
                Command::Domain(Domain::List) => Action::Domains,
                Command::User(User::Add {
                    login,
                    password_stdin,
                }) => {
                    password = read_secret(password_stdin)?;
                    Action::AddUser { login }
                }
                Command::User(User::Passwd {
                    login,
                    password_stdin,
                }) => {
                    password = read_secret(password_stdin)?;
                    Action::Passwd { login }
                }
                Command::User(User::List) => Action::Users,
                Command::User(User::Disable { login }) => Action::Disable { login },
                Command::Alias(Alias::Add {
                    alias,
                    login,
                    allow_send,
                }) => Action::Alias {
                    alias,
                    login,
                    allow_send,
                },
                _ => unreachable!(),
            };
            let reply = admin::request(&config, action, &password)?;
            if reply.code == 0 {
                print!("{}", reply.message);
            } else {
                eprintln!("{}", reply.message);
            }
            return Ok(reply.code);
        }
    }
    println!("ok");
    Ok(0)
}
fn main() -> ExitCode {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) if e.use_stderr() => {
            eprintln!(
                "Invalid arguments. Use --help for usage. Passwords must come from the terminal or stdin."
            );
            return 2.into();
        }
        Err(e) => e.exit(),
    };
    match run(cli) {
        Ok(code) => code.into(),
        Err(error) => {
            eprintln!("{error}");
            error.code().into()
        }
    }
}
