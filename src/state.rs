//! State persistence, backup/restore and secret-masked public views.

use crate::json::{arr, b, n, obj, s, J};
use crate::model::State;
use crate::util;
use std::path::PathBuf;

pub fn state_path() -> PathBuf {
    util::home_dir().join("state.json")
}

/// Load state.json; missing or unreadable/corrupt file yields the default
/// state (direct outbound + default group) rather than failing.
pub fn load() -> State {
    let text = util::read_file_or(&state_path(), "");
    if text.trim().is_empty() {
        return State::default_state();
    }
    match J::parse(&text) {
        Ok(j) => {
            let mut st = State::from_json(&j);
            heal_groups(&mut st);
            st.heal_inbounds();
            st
        }
        Err(_) => State::default_state(),
    }
}

/// Self-heal group routing written by older/buggy clients: members that
/// are not real outbounds (e.g. the group name itself) are dropped and
/// an invalid `selected` resets to the first member, instead of every
/// mutation/sync failing validation until hand-edited.
fn heal_groups(st: &mut State) {
    let outbound_ids: Vec<String> = st.outbounds.iter().map(|o| o.id.clone()).collect();
    for g in &mut st.groups {
        g.members.retain(|m| {
            outbound_ids.iter().any(|id| id == m)
                || st.outbounds.iter().any(|o| &o.name == m)
        });
        // Normalize member names to ids.
        for m in &mut g.members {
            if let Some(o) = st.outbounds.iter().find(|o| &o.name == m) {
                *m = o.id.clone();
            }
        }
        g.members.dedup();
        let selected_ok = g.members.iter().any(|m| m == &g.selected)
            || st.outbounds.iter().any(|o| o.name == g.selected && g.members.contains(&o.id));
        if !selected_ok {
            g.selected = g.members.first().cloned().unwrap_or_default();
        }
    }
}

pub fn save(state: &State) -> Result<(), String> {
    util::ensure_dirs()?;
    util::write_atomic(&state_path(), &state.to_json().pretty())
}

/// Recursively strip secret-looking keys from an `extra` object.
fn redact(j: &J) -> J {
    match j {
        J::Obj(pairs) => {
            let kept: Vec<(String, J)> = pairs
                .iter()
                .filter(|(k, _)| {
                    let k = k.to_lowercase();
                    !(k.contains("private")
                        || k.contains("password")
                        || k.contains("token")
                        || k.contains("secret")
                        || k.contains("variant_paths")
                        || k.contains("wg_config")
                        || k.contains("ovpn")
                        || k.ends_with("_key")
                        || k == "key")
                })
                .map(|(k, v)| (k.clone(), redact(v)))
                .collect();
            J::Obj(kept)
        }
        J::Arr(items) => J::Arr(items.iter().map(redact).collect()),
        other => other.clone(),
    }
}

pub fn user_public(state: &State, u: &crate::model::User) -> J {
    // Attached outbounds = members of the user's own group (read-back
    // for the panel's attach UI; sub config routes via the group).
    let attached: Vec<String> = state
        .find_group(&u.outbound_group)
        .map(|g| {
            g.members
                .iter()
                .filter_map(|m| state.find_outbound(m).map(|o| o.id.clone()))
                .collect()
        })
        .unwrap_or_default();
    obj(vec![
        ("id", s(&u.id)),
        ("name", s(&u.name)),
        ("enabled", b(u.enabled)),
        ("expiry_unix", n(u.expiry_unix)),
        ("expired", b(u.expired())),
        ("traffic_limit_bytes", n(u.traffic_limit_bytes)),
        ("used_bytes", n(u.used_bytes)),
        ("traffic_exceeded", b(u.traffic_exceeded())),
        ("sub_enabled", b(u.sub_enabled)),
        ("has_sub_token", b(!u.sub_token.is_empty())),
        ("has_uuid", b(!u.uuid.is_empty())),
        ("outbound_group", s(&u.outbound_group)),
        ("outbounds", arr(attached.iter().map(|m| s(m)).collect())),
        ("created", n(u.created)),
    ])
}

/// Inbound view for list/get. MTProto carries `tg_link` + `mtproto_secret`
/// (SSH-trusted contract: the panel reads these over SSH; the secret is the
/// client credential, there are no per-user MTProto accounts).
pub fn inbound_public(state: &State, i: &crate::model::Inbound) -> J {
    let reality_public = i.extra.get_str("reality_public");
    let tg_host = if !state.settings.host.is_empty() {
        state.settings.host.clone()
    } else if !state.public_host.is_empty() {
        state.public_host.clone()
    } else {
        i.host.clone()
    };
    obj(vec![
        ("id", s(&i.id)),
        ("name", s(&i.name)),
        ("protocol", s(&i.protocol)),
        ("port", n(i.port as i64)),
        ("enabled", b(i.enabled)),
        ("sni", s(&i.sni)),
        ("path", s(&i.path)),
        ("service_name", s(&i.service_name)),
        ("host", s(&i.host)),
        ("outbound_group", s(&i.outbound_group)),
        ("cert_fingerprint", s(&i.cert_fingerprint)),
        ("cert_pinned", b(!i.cert_fingerprint.is_empty())),
        ("has_cert", b(!i.cert_pem.is_empty() && !i.cert_key_pem.is_empty())),
        ("has_reality_keys", b(!i.extra.get_str("reality_private").is_empty())),
        ("reality_public_key", s(reality_public)),
        ("short_id", s(i.extra.get_str("short_id"))),
        ("tg_link", s(&i.tg_link(&tg_host))),
        ("mtproto_secret", s(&i.mtproto_secret())),
        ("extra", redact(&i.extra)),
    ])
}

pub fn outbound_public(o: &crate::model::Outbound) -> J {
    let profiles = o.wg_profiles();
    obj(vec![
        ("id", s(&o.id)),
        ("name", s(&o.name)),
        ("kind", s(&o.kind)),
        ("enabled", b(o.enabled)),
        ("host", s(&o.host)),
        ("port", n(o.port as i64)),
        ("has_username", b(!o.username.is_empty())),
        ("has_password", b(!o.password.is_empty())),
        ("has_uuid", b(!o.uuid.is_empty())),
        ("flow", s(&o.flow)),
        ("security", s(&o.security)),
        ("sni", s(&o.sni)),
        ("fingerprint", s(&o.fingerprint)),
        ("public_key", s(&o.public_key)),
        ("short_id", s(&o.short_id)),
        ("transport", s(&o.transport)),
        ("path", s(&o.path)),
        ("service_name", s(&o.service_name)),
        ("ws_host", s(&o.ws_host)),
        ("region", s(&o.region)),
        (
            "profile_names",
            arr(profiles.iter().map(|p| s(&p.name)).collect()),
        ),
        ("profile_count", n(profiles.len() as i64)),
        ("has_wg_config", b(!profiles.is_empty())),
        ("has_ovpn_config", b(!o.ovpn_config.trim().is_empty())),
        ("extra", redact(&o.extra)),
    ])
}

pub fn group_public(g: &crate::model::Group) -> J {
    obj(vec![
        ("id", s(&g.id)),
        ("name", s(&g.name)),
        ("strategy", s(&g.strategy)),
        ("members", arr(g.members.iter().map(|m| s(m)).collect())),
        ("selected", s(&g.selected)),
        ("member_count", n(g.members.len() as i64)),
    ])
}

pub fn dns_tunnel_public(d: &crate::model::DnsTunnel) -> J {
    d.to_json()
}

pub fn settings_public(state: &State) -> J {
    state.settings.to_json()
}

pub fn cloudflared_public(state: &State) -> J {
    obj(vec![
        ("enabled", b(state.cloudflared.enabled)),
        ("mode", s(&state.cloudflared.mode)),
        ("has_token", b(!state.cloudflared.token.is_empty())),
        ("hostname", s(&state.cloudflared.hostname)),
        ("target_port", n(state.cloudflared.target_port as i64)),
    ])
}

/// Whole-state public view (no secrets anywhere).
pub fn state_public(state: &State) -> J {
    obj(vec![
        ("version", n(state.version)),
        ("users", arr(state.users.iter().map(|u| user_public(state, u)).collect())),
        ("inbounds", arr(state.inbounds.iter().map(|i| inbound_public(state, i)).collect())),
        ("outbounds", arr(state.outbounds.iter().map(outbound_public).collect())),
        ("groups", arr(state.groups.iter().map(group_public).collect())),
        ("settings", settings_public(state)),
        ("dns_tunnels", arr(state.dns_tunnels.iter().map(dns_tunnel_public).collect())),
        ("cloudflared", cloudflared_public(state)),
        ("has_api_token", b(!state.api_token.is_empty())),
        ("engine_port", n(state.engine_port as i64)),
        ("ssh_port", n(state.ssh_port as i64)),
        ("public_host", s(&state.public_host)),
        ("sandbox", b(state.sandbox)),
    ])
}

/// Backup document. With `secrets=false` every credential is stripped
/// (uuids, tokens, passwords, keys, PEMs, WG/OVPN configs); `restore`
/// regenerates fresh user uuids/tokens, and certs/reality keys are
/// regenerated on next sync.
pub fn backup_json(state: &State, secrets: bool) -> J {
    let inner = if secrets {
        state.to_json()
    } else {
        let mut redacted = state.clone();
        redacted.api_token.clear();
        redacted.cloudflared.token.clear();
        for u in &mut redacted.users {
            u.uuid.clear();
            u.sub_token.clear();
        }
        for i in &mut redacted.inbounds {
            i.cert_pem.clear();
            i.cert_key_pem.clear();
            i.cert_fingerprint.clear();
            i.extra = redact(&i.extra);
        }
        for o in &mut redacted.outbounds {
            o.username.clear();
            o.password.clear();
            o.uuid.clear();
            o.wg_config.clear();
            o.ovpn_config.clear();
            for p in &mut o.profiles {
                p.wg_config.clear();
            }
            o.extra = redact(&o.extra);
        }
        redacted.to_json()
    };
    obj(vec![
        ("acheron_backup", n(1)),
        ("exported_at", n(util::now_unix())),
        ("secrets", b(secrets)),
        ("state", inner),
    ])
}

/// Restore from a backup document (wrapper or bare state object).
/// Missing ids/uuids/tokens are generated; result is validated.
pub fn restore(j: &J) -> Result<State, String> {
    let inner = j.get("state").unwrap_or(j);
    let mut state = State::from_json(inner);

    let mut used_ids: Vec<String> = Vec::new();
    let mut fresh_id = |name: &str, used: &mut Vec<String>| -> String {
        let base = util::slug(name);
        let mut candidate = base.clone();
        let mut counter = 2;
        while used.contains(&candidate) {
            candidate = format!("{}-{}", base, counter);
            counter += 1;
        }
        used.push(candidate.clone());
        candidate
    };

    for u in &mut state.users {
        if u.id.is_empty() {
            u.id = fresh_id(&u.name, &mut used_ids);
        } else {
            used_ids.push(u.id.clone());
        }
        if u.uuid.is_empty() {
            u.uuid = util::uuid4();
        }
        if u.sub_token.is_empty() {
            u.sub_token = util::rand_hex(16);
        }
        if u.created == 0 {
            u.created = util::now_unix();
        }
    }
    used_ids.clear();
    for i in &mut state.inbounds {
        if i.id.is_empty() {
            i.id = fresh_id(&i.name, &mut used_ids);
        } else {
            used_ids.push(i.id.clone());
        }
    }
    used_ids.clear();
    for o in &mut state.outbounds {
        if o.id.is_empty() {
            o.id = fresh_id(&o.name, &mut used_ids);
        } else {
            used_ids.push(o.id.clone());
        }
    }
    used_ids.clear();
    for g in &mut state.groups {
        if g.id.is_empty() {
            g.id = fresh_id(&g.name, &mut used_ids);
        } else {
            used_ids.push(g.id.clone());
        }
    }
    used_ids.clear();
    for d in &mut state.dns_tunnels {
        if d.id.is_empty() {
            d.id = fresh_id(&d.name, &mut used_ids);
        } else {
            used_ids.push(d.id.clone());
        }
    }
    if state.outbounds.is_empty() {
        state.outbounds = State::default_state().outbounds;
    }
    if state.groups.is_empty() {
        state.groups = State::default_state().groups;
    }
    state.heal_inbounds();
    state.validate()?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Inbound, Outbound, User};

    fn sample() -> State {
        let mut st = State::default_state();
        st.api_token = "api-secret".to_string();
        st.users.push(User {
            id: "u1".to_string(),
            name: "🔥 Mahdi".to_string(),
            uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            sub_token: "sub-secret".to_string(),
            ..User::default()
        });
        st.inbounds.push(Inbound {
            id: "ws".to_string(),
            name: "WS".to_string(),
            protocol: "vless-ws".to_string(),
            port: 8443,
            cert_fingerprint: "abcd".to_string(),
            cert_pem: "PEM".to_string(),
            cert_key_pem: "KEY".to_string(),
            ..Inbound::default()
        });
        st.outbounds.push(Outbound {
            id: "s1".to_string(),
            name: "Socks".to_string(),
            kind: "socks".to_string(),
            host: "1.2.3.4".to_string(),
            port: 1080,
            password: "pw-secret".to_string(),
            ..Outbound::default()
        });
        st
    }

    #[test]
    fn public_views_mask_secrets() {
        let st = sample();
        let text = state_public(&st).stringify();
        for secret in ["api-secret", "sub-secret", "pw-secret", "11111111", "\"PEM\"", "\"KEY\""] {
            assert!(!text.contains(secret), "leaked {}", secret);
        }
        assert!(text.contains("has_sub_token"));
        assert!(text.contains("cert_pinned"));
        assert!(text.contains("profile_count"));
    }

    #[test]
    fn backup_restore_without_secrets_regenerates() {
        let st = sample();
        let backup = backup_json(&st, false);
        let text = backup.stringify();
        assert!(!text.contains("sub-secret"));
        assert!(!text.contains("pw-secret"));
        let restored = restore(&backup).unwrap();
        assert_eq!(restored.users[0].name, "🔥 Mahdi");
        assert!(!restored.users[0].uuid.is_empty());
        assert_ne!(restored.users[0].uuid, st.users[0].uuid);
        assert!(!restored.users[0].sub_token.is_empty());

        let full = restore(&backup_json(&st, true)).unwrap();
        assert_eq!(full.users[0].uuid, st.users[0].uuid);
        assert_eq!(full.api_token, "api-secret");
    }
}
