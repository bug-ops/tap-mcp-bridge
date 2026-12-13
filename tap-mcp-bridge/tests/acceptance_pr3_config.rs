//! Acceptance tests for merchant configuration loading (#351, and the `TAP_` credential name
//! rule of #350).

use std::{assert_matches, path::PathBuf};

use tap_mcp_bridge::{BridgeError, DefaultMerchant, merchant::PaginationStyle};

fn example(name: &str) -> PathBuf {
    // A nextest archive runs from another checkout, so the run-time value wins.
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    manifest.join("examples/merchants").join(name)
}

/// The `[auth]` blocks an example file offers as comments, uncommented.
fn suggested_auth_blocks(toml: &str) -> Vec<String> {
    let mut blocks: Vec<String> = Vec::new();
    let mut open = false;
    for line in toml.lines() {
        match line.strip_prefix("# ") {
            Some("[auth]") => {
                blocks.push("[auth]\n".to_owned());
                open = true;
            }
            Some(field) if open && field.contains(" = ") => {
                let block = blocks.last_mut().expect("open block");
                block.push_str(field);
                block.push('\n');
            }
            _ => open = false,
        }
    }
    blocks
}

fn config_with_env_var(auth_type: &str, env_var: &str) -> String {
    let header = if auth_type == "api_key" {
        "header = \"X-Api-Key\"\n"
    } else {
        ""
    };
    format!(
        "name = \"M\"\nbase_url = \"https://api.example.com\"\n[auth]\ntype = \
         \"{auth_type}\"\n{header}env_var = \"{env_var}\"\n"
    )
}

// #351

#[test]
fn test_example_merchant_files_load_with_their_pagination_style() {
    for name in ["acme-store.toml", "shopify-style.toml", "standard-tap.toml"] {
        let merchant = DefaultMerchant::from_file(example(name)).expect(name);
        let config = merchant.config();
        let style = &config.pagination;
        let expected = match name {
            "acme-store.toml" => matches!(style, PaginationStyle::OffsetBased),
            "shopify-style.toml" => matches!(style, PaginationStyle::CursorBased),
            _ => matches!(style, PaginationStyle::PageBased),
        };
        assert!(expected, "{name}: {style:?}");
        assert!(!config.field_mappings.response.contains_key("pagination"), "{name}");
    }
}

// #350 (critic N1): names starting with TAP_ are reserved for the bridge's own secrets.

#[test]
fn test_from_toml_rejects_tap_prefixed_credential_env_names() {
    for auth_type in ["bearer", "api_key"] {
        for env_var in ["TAP_SIGNING_KEY", "TAP_MERCHANT_TOKEN", "tap_signing_key", "Tap_x", "TAP_"]
        {
            let result = DefaultMerchant::from_toml(&config_with_env_var(auth_type, env_var));
            assert_matches!(
                result,
                Err(BridgeError::MerchantConfigError(_)),
                "{auth_type} {env_var}"
            );
        }
    }
}

/// Characterization: passes before the change and pins that only the prefix is reserved.
#[test]
fn test_from_toml_accepts_credential_env_names_that_only_resemble_the_prefix() {
    for env_var in ["MY_TAP_KEY", "TAPIOCA_KEY", "TAP", "_TAP_KEY", "ACME_API_KEY"] {
        DefaultMerchant::from_toml(&config_with_env_var("bearer", env_var)).expect(env_var);
    }
}

#[test]
fn test_example_merchant_auth_suggestions_load_and_avoid_the_tap_prefix() {
    let toml = std::fs::read_to_string(example("standard-tap.toml")).expect("example");
    let blocks = suggested_auth_blocks(&toml);
    assert_eq!(blocks.len(), 2, "api_key and bearer suggestions");
    for block in blocks {
        let merchant = DefaultMerchant::from_toml(&format!("{toml}\n{block}"));
        let merchant = merchant.expect("uncommented suggestion loads");
        assert!(merchant.config().auth.is_some(), "{block}");
        assert!(!block.contains("env_var = \"TAP_"), "{block}");
    }
}
