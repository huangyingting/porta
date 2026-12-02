use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use porta_keygen::{
    generate, generate_manifest_keypair, sign_manifest_file, Options, SignManifestOptions,
};

#[derive(Debug, Parser)]
#[command(
    name = "porta-keygen",
    bin_name = "porta-keygen",
    about = "Generate a self-signed Porta certificate, manifest keypair, or signed manifest",
    disable_version_flag = true
)]
struct Arguments {
    #[arg(
        long,
        default_value = "server.crt",
        help = "Output certificate path (must not exist)"
    )]
    cert: PathBuf,
    #[arg(
        long,
        default_value = "server.key",
        help = "Output private-key path (must not exist)"
    )]
    key: PathBuf,
    #[arg(
        long,
        default_value = "localhost,127.0.0.1",
        help = "Comma-separated certificate DNS names and IP addresses"
    )]
    hosts: String,
    #[arg(
        long,
        default_value = "720h",
        value_parser = parse_duration,
        help = "Certificate or signed-manifest validity"
    )]
    valid_for: Duration,
    #[arg(
        long,
        help = "ECDSA P-256 manifest signing private key path (generated when paired with --manifest-public-key, or read when paired with --sign-manifest)"
    )]
    manifest_signing_key: Option<PathBuf>,
    #[arg(
        long = "manifest-extra-signing-key",
        help = "Additional ECDSA P-256 manifest signing private key path for zero-downtime key rotation (repeatable, used with --sign-manifest)"
    )]
    manifest_extra_signing_keys: Vec<PathBuf>,
    #[arg(
        long,
        help = "Output path for the base64url SPKI manifest public key (used with --manifest-signing-key)"
    )]
    manifest_public_key: Option<PathBuf>,
    #[arg(
        long,
        help = "Unsigned gateway manifest JSON input path to sign (and optionally encrypt)"
    )]
    sign_manifest: Option<PathBuf>,
    #[arg(
        long,
        help = "Output path for the signed/encrypted manifest JSON (used with --sign-manifest)"
    )]
    manifest_output: Option<PathBuf>,
    #[arg(
        long,
        help = "Optional secret file (>=12 chars) for AES-256-GCM manifest encryption with --sign-manifest"
    )]
    manifest_secret_file: Option<PathBuf>,
    #[arg(
        long,
        help = "Optional output path for DNS TXT value ('porta-manifest=<base64url>') with --sign-manifest"
    )]
    manifest_dns_txt: Option<PathBuf>,
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    porta_wire::duration::parse_duration(value).map_err(|error| error.to_string())
}

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() == 1 && matches!(arguments[0].as_str(), "--version" | "-version") {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let arguments = Arguments::parse();
    if arguments.sign_manifest.is_some() || arguments.manifest_output.is_some() {
        let (Some(input_path), Some(signing_key_path), Some(output_path)) = (
            arguments.sign_manifest.as_deref(),
            arguments.manifest_signing_key.as_deref(),
            arguments.manifest_output.as_deref(),
        ) else {
            eprintln!(
                "porta-keygen: --sign-manifest requires both --manifest-signing-key and --manifest-output"
            );
            std::process::exit(1);
        };
        match sign_manifest_file(SignManifestOptions {
            input_path,
            signing_key_path,
            extra_signing_key_paths: &arguments.manifest_extra_signing_keys,
            output_path,
            secret_path: arguments.manifest_secret_file.as_deref(),
            dns_txt_output_path: arguments.manifest_dns_txt.as_deref(),
            valid_for: arguments.valid_for,
        }) {
            Ok(manifest) => {
                println!(
                    "signed manifest seq={} gateways={} expires_at={} -> {}",
                    manifest.sequence,
                    manifest.gateways.len(),
                    manifest.expires_at,
                    output_path.display()
                );
                return;
            }
            Err(error) => {
                eprintln!("porta-keygen: {error}");
                std::process::exit(1);
            }
        }
    }
    if arguments.manifest_signing_key.is_some() || arguments.manifest_public_key.is_some() {
        let (Some(private_path), Some(public_path)) = (
            arguments.manifest_signing_key.as_deref(),
            arguments.manifest_public_key.as_deref(),
        ) else {
            eprintln!(
                "porta-keygen: both --manifest-signing-key and --manifest-public-key are required"
            );
            std::process::exit(1);
        };
        match generate_manifest_keypair(private_path, public_path) {
            Ok(public_key) => {
                println!(
                    "created {} and {} (manifest_key={public_key})",
                    private_path.display(),
                    public_path.display()
                );
                return;
            }
            Err(error) => {
                eprintln!("porta-keygen: {error}");
                std::process::exit(1);
            }
        }
    }
    let hosts = arguments
        .hosts
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if let Err(error) = generate(
        &arguments.cert,
        &arguments.key,
        Options {
            hosts,
            valid_for: arguments.valid_for,
        },
    ) {
        eprintln!("porta-keygen: {error}");
        std::process::exit(1);
    }
    println!(
        "created {} and {}",
        arguments.cert.display(),
        arguments.key.display()
    );
}
