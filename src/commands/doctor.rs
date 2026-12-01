use crate::commands::Cli;
use crate::config::Config;
use crate::env;
use crate::error::Result;
use crate::providers::get_provider_resolved;

/// Print a report on config, secrets, providers, and environment
///
/// Validates the config for the active profile, counts its secrets and
/// providers, shows `FNOX_PROFILE`, and tests each provider's connection. It
/// also warns when an exported `FNOX_AGE_KEY` undermines a top-level
/// `env = "exec"` or `env = false`. Secret values are not resolved; use
/// `fnox check` for that.
#[derive(Debug, usage_rs::Args)]
#[usage(alias("dr"))]
#[usage(
    example("fnox doctor", header = "Report on the current project"),
    example("fnox -P production doctor", header = "Report on another profile"),
    after_long_help = "See also:\n- Troubleshooting: https://fnox.jdx.dev/guide/troubleshooting"
)]
pub struct DoctorCommand;

impl DoctorCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let profile = Config::get_profiles(cli.profile.as_slice());
        let profile_display = Config::display_profiles(&profile);

        println!("🏥 Fnox Doctor Report");
        println!("====================");
        println!();

        // Config file info
        println!("📄 Configuration:");
        println!("  File: fnox.toml");
        println!("  Profile: {}", profile_display);

        config.validate()?;
        println!("  Status: ✓ Loaded successfully");
        println!();

        // Secrets info
        println!("🔐 Secrets:");
        match config.get_secrets(&profile) {
            Ok(secrets) => {
                println!("  Count: {}", secrets.len());
                if !secrets.is_empty() {
                    let mut with_values = 0;
                    let mut required = 0;
                    let mut with_providers = 0;

                    for secret in secrets.values() {
                        if secret.has_value() {
                            with_values += 1;
                        }
                        if secret.provider().is_some() {
                            with_providers += 1;
                        }
                        if secret.if_missing == Some(crate::config::IfMissing::Error) {
                            required += 1;
                        }
                    }

                    println!("  With value source: {}", with_values);
                    println!("  Required: {}", required);
                    println!("  Using providers: {}", with_providers);

                    let missing_values: Vec<(&String, &str)> = secrets
                        .iter()
                        .filter(|(_, secret)| secret.provider_without_value())
                        .filter_map(|(name, secret)| secret.provider().map(|p| (name, p)))
                        .collect();

                    if secrets.len() <= 10 {
                        println!("  Secrets:");
                        for (name, secret) in &secrets {
                            let status = if secret.provider_without_value() {
                                "⚠"
                            } else if secret.has_value() {
                                "✓"
                            } else {
                                "?"
                            };
                            let provider = secret.provider().unwrap_or("plain");
                            println!("    {} {} (provider: {})", status, name, provider);
                        }
                    }

                    for (name, provider) in missing_values {
                        println!(
                            "  ⚠ {} uses provider '{}' but has no `value`, so the provider is never asked for it.",
                            name, provider
                        );
                        println!(
                            "    Set `value` to the key to look up, e.g. {} = {{ provider = \"{}\", value = \"{}\" }}",
                            name, provider, name
                        );
                    }
                }
            }
            Err(_) => {
                println!("  Status: Profile not found");
            }
        }
        println!();

        // Providers info
        println!("🔧 Providers:");
        let providers = config.get_providers(&profile)?;
        println!("  Count: {}", providers.len());

        if !providers.is_empty() {
            println!("  Providers:");
            for (name, provider_config) in &providers {
                println!("    {} ({})", name, provider_config.provider_type());
            }
        }
        println!();

        // Environment info
        println!("🌍 Environment:");
        if !env::FNOX_PROFILE.is_empty() {
            println!(
                "  FNOX_PROFILE: {}",
                Config::display_profiles(&env::FNOX_PROFILE)
            );
        } else {
            println!("  FNOX_PROFILE: (not set)");
        }

        // A top-level env = "exec" / env = false posture is meant to keep
        // secrets out of the interactive shell — but an exported FNOX_AGE_KEY
        // is itself a shell-visible master credential that undermines it.
        if let Some(env_default) = config.env
            && !env_default.in_shell()
            && env::FNOX_AGE_KEY.is_some()
        {
            println!(
                "  ⚠ FNOX_AGE_KEY is exported in this shell while the top-level `env` \
                 default keeps secrets out of it."
            );
            println!("    Anything running in this shell can decrypt your secrets with that key.");
            println!("    Consider `age_key_file` or an OS keychain instead.");
        }

        // Test providers
        if !providers.is_empty() {
            println!();
            println!("🔍 Provider Health:");
            for (name, provider_config) in &providers {
                match get_provider_resolved(&config, &profile, name, provider_config).await {
                    Ok(provider) => {
                        print!("  {}: Testing...", name);
                        match provider.test_connection().await {
                            Ok(_) => println!(" ✓"),
                            Err(e) => println!(" ✗ {}", e),
                        }
                    }
                    Err(e) => {
                        println!("  {}: ✗ Failed to initialize: {}", name, e);
                    }
                }
            }
        }

        // Summary
        println!();
        println!("📊 Summary:");
        let total_secrets = config.get_secrets(&profile).map(|s| s.len()).unwrap_or(0);
        println!("  Total secrets: {}", total_secrets);
        println!("  Total providers: {}", providers.len());

        println!();
        println!("💡 Tips:");
        if total_secrets == 0 {
            println!("  - Add secrets with: fnox set <name> <value>");
        }
        if providers.is_empty() && total_secrets > 3 {
            println!("  - Consider using a provider for better secret management");
        }
        println!("  - Run 'fnox check' to validate your configuration");

        Ok(())
    }
}
