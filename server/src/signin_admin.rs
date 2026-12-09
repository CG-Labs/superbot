//! Settings → Sign-in for admins (ADR 0353): which sign-in providers are on and what each
//! still needs, the redirect URI to register, and a switch that hides one from the sign-in
//! screen. Credentials stay in `.env` or `botctl secret set`: nothing here takes or shows a
//! secret, so a stolen admin session can't swap a provider's client secret.

use crate::audit::Who;
use crate::sso::{Provider, Sso, BY_CREDENTIALS};
use crate::{bad, not_found, ApiError, AppState, Auth, Res};
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

fn key(id: &str) -> String {
    format!("sso.{id}.hidden")
}

/// An admin hid provider `id` from the sign-in screen.
pub fn hidden(a: &Auth, id: &str) -> bool {
    a.app.as_ref().is_some_and(|app| app.db.setting(&key(id)).is_some())
}

/// Whether `p` is offered: set up in full and not hidden. A hidden provider starts no
/// sign-in or link, as if it weren't set up; sessions it made stay.
pub fn offered(a: &Auth, p: &Provider) -> bool {
    p.ready() && !hidden(a, &p.id)
}

fn label(id: &str) -> &'static str {
    match id {
        "entra" => "Microsoft",
        "google" => "Google",
        "github" => "GitHub",
        "apple" => "Apple",
        _ => "",
    }
}

fn secret_set(name: &str) -> bool {
    crate::secrets::global().source(name).ok().flatten().is_some()
}

/// Why `id` stays off, from what botd's start found.
fn warning(sso: &Sso, id: &str) -> Option<String> {
    sso.warnings
        .iter()
        .find(|w| w.split_once(" stay").is_some_and(|(ids, _)| ids.split(", ").any(|i| i == id)))
        .cloned()
}

fn redirect_uri(a: &Auth, id: &str) -> Option<String> {
    match a.sso.public_url() {
        Some(_) => Some(a.sso.callback_url(id)),
        None => a.accounts.base.as_deref().filter(|b| !b.is_empty()).map(|b| format!("{}/api/auth/sso/{id}/callback", b.trim_end_matches('/'))),
    }
}

fn view(a: &Auth, id: &str) -> Option<Value> {
    let v = match a.sso.provider(id) {
        Some(p) => {
            let missing: Vec<String> = match p.not_ready() {
                Some(_) if !p.saml_sp() && !secret_set(&p.env_var()) => vec![p.env_var()],
                _ => Vec::new(),
            };
            json!({
                "id": p.id, "label": p.label, "type": p.type_name(), "on": p.ready(), "hidden": hidden(a, id),
                "missing": missing, "redirectUri": redirect_uri(a, id), "warning": p.not_ready().or_else(|| warning(&a.sso, id)),
            })
        }
        None => {
            let (_, lacks) = a.sso.unset.iter().find(|(i, _)| i == id)?;
            let mut missing = lacks.clone();
            let secret = Sso::secret_var(id);
            if !secret_set(&secret) {
                missing.push(secret);
            }
            json!({
                "id": id, "label": label(id), "type": id, "on": false, "hidden": hidden(a, id),
                "missing": missing, "redirectUri": redirect_uri(a, id), "warning": warning(&a.sso, id),
            })
        }
    };
    Some(v)
}

/// `GET /api/admin/sign-in`: providers, sign-up policy, password sign-in, email, and how many
/// accounts wait for approval.
pub async fn get(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>) -> Json<Value> {
    let mut ids: Vec<String> = BY_CREDENTIALS.iter().map(|s| s.to_string()).collect();
    ids.extend(a.sso.providers.iter().map(|p| p.id.clone()).filter(|id| !BY_CREDENTIALS.contains(&id.as_str())));
    let providers: Vec<Value> = ids.iter().filter_map(|id| view(&a, id)).collect();
    let acc = &a.accounts;
    Json(json!({
        "providers": providers,
        "signup": { "policy": acc.signup.as_str(), "role": acc.role, "domains": acc.domains },
        "password": acc.email_signin,
        "email": acc.mailer.is_some(),
        "pending": app.db.pending_accounts().len(),
    }))
}

/// `PUT /api/admin/sign-in/providers/{id} {hidden}`: shows or hides a provider on the
/// sign-in screen.
pub async fn set_provider(State(app): State<AppState>, Extension(a): Extension<Arc<Auth>>, Extension(by): Extension<Who>, Path(id): Path<String>, Json(v): Json<Value>) -> Res {
    if a.sso.provider(&id).is_none() && !BY_CREDENTIALS.contains(&id.as_str()) {
        return Err(not_found("Provider"));
    }
    let to = v["hidden"].as_bool().ok_or_else(|| bad("hidden must be true or false"))?;
    if to != hidden(&a, &id) {
        let k = key(&id);
        if !app.db.write_settings(&[(k.as_str(), to.then_some("1"))]) {
            return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Couldn't save the setting".into()));
        }
        let action = if to { "sso.provider_hidden" } else { "sso.provider_shown" };
        app.db.record(&by.event(action).target("sso_provider", &id).details(json!({ "hidden": to })));
    }
    view(&a, &id).map(Json).ok_or_else(|| not_found("Provider"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_name_their_providers() {
        let mut sso = Sso::default();
        sso.warnings = vec!["apple stays off: SSO_APPLE_TEAM_ID is set but SSO_APPLE_CLIENT_ID isn't".into(), "google, github stay off: SSO_PUBLIC_URL must be https".into()];
        assert!(warning(&sso, "apple").unwrap().starts_with("apple stays off"));
        assert!(warning(&sso, "github").unwrap().contains("SSO_PUBLIC_URL"));
        assert_eq!(warning(&sso, "entra"), None);
        assert_eq!(warning(&sso, "goo"), None);
    }

    #[test]
    fn built_in_providers_that_stay_off_say_what_they_lack() {
        let vars = [("PUBLIC_URL", "https://bot.example.com"), ("SSO_GOOGLE_CLIENT_ID", "g"), ("SSO_APPLE_KEY_ID", "KEY1234567")];
        let sso = Sso::from_vars(&|k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())).unwrap();
        let unset: Vec<(&str, Vec<&str>)> = sso.unset.iter().map(|(id, l)| (id.as_str(), l.iter().map(String::as_str).collect())).collect();
        assert_eq!(unset, [("entra", vec!["SSO_ENTRA_CLIENT_ID"]), ("github", vec!["SSO_GITHUB_CLIENT_ID"]), ("apple", vec!["SSO_APPLE_CLIENT_ID", "SSO_APPLE_TEAM_ID"])]);
        let none = Sso::from_vars(&|_| None).unwrap();
        assert!(none.unset.iter().all(|(_, l)| l.contains(&"SSO_PUBLIC_URL".to_string())) && none.unset.len() == 4);
        assert_eq!(Sso::secret_var("apple"), "SSO_APPLE_PRIVATE_KEY");
    }
}
