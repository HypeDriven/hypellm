//! `alias … gate=`, `target … adapter=true`, and `settings lora_gate_*`.
//!
//! The property every refusal here protects: an adapter target is reachable
//! only through an alias the LoRA serving gate is asked about. A configuration
//! that could serve one any other way does not load.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "specification 18.2 permits these in tests"
)]

use hypellm_config::{GateErrorPolicy, GateMode, load};
use hypellm_core::ids::{AliasId, TargetId};

const SETTINGS: &str = "settings state_dir=/tmp/x lora_gate_socket=/run/lora-gate.sock";

const BASE: &str = "tenant id=acme
provider id=p family=llamacpp scheme=http host=127.0.0.1 port=8000
target id=p:base provider=p model=m capabilities=chat context=8192 max_output=1024
target id=p:v2 provider=p model=m-lora-v2 adapter=true capabilities=chat context=8192 max_output=1024
target id=p:v3 provider=p model=m-lora-v3 adapter=true capabilities=chat context=8192 max_output=1024
binding id=default scope=tenant:acme prefer=*
grant scope=tenant:acme model=* allow=true
";

const EVERY: &str = "alias id=every gate=auto targets=p:base,p:v2,p:v3\n";

fn with(settings: &str, aliases: &str) -> Result<hypellm_config::ValidatedConfig, Vec<String>> {
    // `every` keeps all three targets reachable whatever the case under test
    // names; an unreachable target is refused for a reason of its own.
    load(&format!("{settings}\n{BASE}{EVERY}{aliases}\n"), 1)
        .map_err(|errors| errors.iter().map(|e| e.code.to_owned()).collect())
}

fn codes(aliases: &str) -> Vec<String> {
    with(SETTINGS, aliases).expect_err(aliases)
}

#[test]
fn an_explicit_alias_serves_one_adapter_and_refuses_on_gate_error() {
    let config = with(SETTINGS, "alias id=m-lora-v2 gate=explicit targets=p:v2").expect("loads");
    let gate = &config.gates[&AliasId::new("m-lora-v2").unwrap()];
    assert_eq!(gate.mode, GateMode::Explicit);
    assert_eq!(gate.on_error, GateErrorPolicy::Refuse);
    assert_eq!(gate.adapter.as_deref(), Some("m-lora-v2"));
    assert!(config.adapter_targets.contains(&TargetId::new("p:v2").unwrap()));
    assert!(!config.adapter_targets.contains(&TargetId::new("p:base").unwrap()));
}

#[test]
fn an_auto_alias_defaults_to_the_base_model_when_the_gate_cannot_decide() {
    let config = with(SETTINGS, "alias id=m gate=auto targets=p:base,p:v2,p:v3").expect("loads");
    let gate = &config.gates[&AliasId::new("m").unwrap()];
    assert_eq!(gate.mode, GateMode::Auto);
    assert_eq!(gate.on_error, GateErrorPolicy::Base);
    assert_eq!(gate.adapter, None);

    let refusing = with(SETTINGS, "alias id=m gate=auto on_gate_error=refuse targets=p:base,p:v2")
        .expect("loads");
    assert_eq!(
        refusing.gates[&AliasId::new("m").unwrap()].on_error,
        GateErrorPolicy::Refuse
    );
}

#[test]
fn an_adapter_reachable_through_an_ungated_alias_is_refused() {
    // By the alias naming it...
    assert!(codes("alias id=m targets=p:base,p:v2").contains(&"ungated_adapter".to_owned()));
    // ...and by the target publishing the alias, the other way they meet.
    let published = format!(
        "{SETTINGS}\n{}{EVERY}alias id=m targets=p:base\n",
        BASE.replace("model=m-lora-v3 adapter=true", "model=m-lora-v3 adapter=true aliases=m")
    );
    let errors: Vec<String> = load(&published, 1)
        .expect_err("published through an ungated alias")
        .iter()
        .map(|e| e.code.to_owned())
        .collect();
    assert!(errors.contains(&"ungated_adapter".to_owned()), "{errors:?}");
}

#[test]
fn an_explicit_alias_never_falls_back_to_the_base_model() {
    // Not by naming a base target...
    assert!(
        codes("alias id=x gate=explicit targets=p:v2,p:base")
            .contains(&"explicit_gate_base_target".to_owned())
    );
    // ...not by its error policy...
    assert!(
        codes("alias id=x gate=explicit on_gate_error=base targets=p:v2")
            .contains(&"invalid_gate".to_owned())
    );
    // ...and not by naming two adapters, which would make the arm ambiguous.
    assert!(
        codes("alias id=x gate=explicit targets=p:v2,p:v3")
            .contains(&"explicit_gate_models".to_owned())
    );
}

#[test]
fn an_auto_alias_needs_a_base_target_to_fall_back_to() {
    assert!(
        codes("alias id=m gate=auto targets=p:v2,p:v3")
            .contains(&"auto_gate_without_base".to_owned())
    );
}

#[test]
fn a_gate_needs_its_socket_and_a_policy_needs_a_gate() {
    let errors = with("settings state_dir=/tmp/x", "alias id=x gate=explicit targets=p:v2")
        .expect_err("no socket");
    assert!(errors.contains(&"gate_without_socket".to_owned()), "{errors:?}");
    assert!(
        codes("alias id=m on_gate_error=base targets=p:base")
            .contains(&"gate_policy_without_gate".to_owned())
    );
    assert!(codes("alias id=m gate=maybe targets=p:base").contains(&"invalid_gate".to_owned()));
}

#[test]
fn gate_bounds_that_cannot_work_are_refused_rather_than_clamped() {
    for fields in [
        "lora_gate_timeout_ms=0",
        "lora_gate_timeout_ms=10001",
        "lora_gate_max_stream_ms=0",
    ] {
        let errors = with(&format!("{SETTINGS} {fields}"), "alias id=m targets=p:base")
            .expect_err(fields);
        assert!(errors.contains(&"invalid_lora_gate_settings".to_owned()), "{fields}: {errors:?}");
    }
    let defaults = with(SETTINGS, "alias id=m targets=p:base").expect("loads");
    assert_eq!(defaults.settings.lora_gate_timeout_ms, 1_000);
    assert_eq!(defaults.settings.lora_gate_max_stream_ms, 900_000);
}

#[test]
fn an_adapter_model_outside_the_gate_wire_alphabet_is_refused() {
    for bad_model in ["org/m-lora-v2", "m lora v2", &format!("m-{}", "a".repeat(127))] {
        let doc = format!(
            "{SETTINGS}\n{}{EVERY}\n",
            BASE.replace("model=m-lora-v2", &format!("model=\"{bad_model}\""))
        );
        let errors: Vec<String> = load(&doc, 1)
            .expect_err(bad_model)
            .iter()
            .map(|e| e.code.to_owned())
            .collect();
        assert!(
            errors.contains(&"invalid_adapter_model".to_owned()),
            "{bad_model}: {errors:?}"
        );
    }
}

#[test]
fn a_configuration_with_no_adapters_is_unchanged() {
    let plain = load(
        "settings state_dir=/tmp/x
tenant id=acme
provider id=p family=llamacpp scheme=http host=127.0.0.1 port=8000
target id=p:base provider=p model=m capabilities=chat context=8192 max_output=1024
alias id=m targets=p:base
binding id=default scope=tenant:acme prefer=*
grant scope=tenant:acme model=* allow=true
",
        1,
    )
    .expect("loads");
    assert!(plain.gates.is_empty());
    assert!(plain.adapter_targets.is_empty());
}
