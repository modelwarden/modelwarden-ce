//! Owned loopback SCM/Issues peers. No destination or secret comes from the host.
use axum::{
    Json, body,
    extract::Request,
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tokio::sync::{Mutex, Notify};

#[derive(Clone)]
pub struct IntegrationWorld {
    state: Arc<Mutex<World>>,
    release: Arc<Notify>,
    config_path: PathBuf,
}
#[derive(Default)]
struct World {
    modes: HashMap<String, String>,
    receipts: Vec<Value>,
    tickets: HashMap<String, Vec<Value>>,
}
impl IntegrationWorld {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            state: Arc::new(Mutex::new(World::default())),
            release: Arc::new(Notify::new()),
            config_path,
        }
    }
    pub fn handles(path: &str) -> bool {
        path.starts_with("/repos/")
            || path.starts_with("/api/v4/projects/")
            || path.starts_with("/rest/api/3/")
            || path == "/graphql"
    }
    pub async fn mode(&self, value: Value) -> Response {
        let provider = value["provider"].as_str().unwrap_or_default();
        let mode = value["mode"].as_str().unwrap_or_default();
        if !["github", "gitlab", "jira", "linear"].contains(&provider)
            || ![
                "success", "auth", "failure", "reject", "unknown", "delay", "release",
            ]
            .contains(&mode)
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if mode == "release" {
            self.release.notify_one();
        } else {
            self.state
                .lock()
                .await
                .modes
                .insert(provider.into(), mode.into());
        }
        Json(json!({"accepted":true})).into_response()
    }
    pub async fn snapshot(&self) -> Value {
        let world = self.state.lock().await;
        json!({"receipts":world.receipts, "remote_tickets":world.tickets.iter().map(|(key, rows)| (key.clone(),rows.len())).collect::<HashMap<_,_>>()})
    }
    pub async fn handle(&self, request: Request) -> Response {
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_string();
        let method = request.method().clone();
        let headers = request.headers().clone();
        let provider = if path.starts_with("/repos/") {
            "github"
        } else if path.starts_with("/api/v4/") {
            "gitlab"
        } else if path.starts_with("/rest/") {
            "jira"
        } else {
            "linear"
        };
        let expected = match provider {
            "github" => "Bearer fixture-github-token".to_string(),
            "gitlab" => "fixture-gitlab-token".to_string(),
            "jira" => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode("fixture@example.test:fixture-jira-token")
            ),
            _ => "fixture-linear-token".to_string(),
        };
        let auth_valid = headers
            .get(if provider == "gitlab" {
                "private-token"
            } else {
                "authorization"
            })
            .and_then(|v| v.to_str().ok())
            == Some(expected.as_str());
        let bytes = body::to_bytes(request.into_body(), 512 * 1024)
            .await
            .unwrap_or_default();
        let input: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let create = (provider == "jira" && path == "/rest/api/3/issue" && method == Method::POST)
            || (provider == "linear"
                && input["query"]
                    .as_str()
                    .is_some_and(|s| s.contains("issueCreate")));
        let scm = provider == "github" || provider == "gitlab";
        let content = path.contains("/contents/") || path.contains("/repository/files/");
        let operation = if scm {
            if content { "config" } else { "commits" }
        } else if create {
            "create"
        } else {
            "reconcile"
        };
        let description = if provider == "jira" {
            input
                .pointer("/fields/description")
                .cloned()
                .unwrap_or(Value::Null)
                .to_string()
        } else {
            input
                .pointer("/variables/input/description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let marker = description
            .find("ModelWarden delivery:")
            .map(|start| {
                description[start..]
                    .chars()
                    .take_while(|c| *c != '"' && *c != '\\' && *c != '\n')
                    .collect::<String>()
            })
            .unwrap_or_default();
        let mut state = self.state.lock().await;
        let mode = state
            .modes
            .get(provider)
            .cloned()
            .unwrap_or_else(|| "success".into());
        let remote_id = format!(
            "MW-{}",
            state.tickets.values().map(Vec::len).sum::<usize>() + 1
        );
        state.receipts.push(json!({"provider":provider,"operation":operation,"path":path,"query":query,"method":method.as_str(),"auth_valid":auth_valid,"mode":mode,"marker_sha256":if marker.is_empty() {String::new()} else {format!("{:x}",Sha256::digest(marker.as_bytes()))},"remote_id":if create {Some(remote_id.clone())} else {None},"settings":if provider=="jira" {json!({"project":input.pointer("/fields/project/key"),"issue_type":input.pointer("/fields/issuetype/id")})} else {json!({"team_id":input.pointer("/variables/input/teamId"),"state_id":input.pointer("/variables/input/stateId")})}}));
        drop(state);
        if !auth_valid || mode == "auth" {
            return (StatusCode::UNAUTHORIZED, "PRIVATE_INTEGRATION_BODY_CANARY").into_response();
        }
        if mode == "failure" {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("Retry-After", "0")],
                "PRIVATE_INTEGRATION_BODY_CANARY",
            )
                .into_response();
        }
        if mode == "reject" {
            return (StatusCode::BAD_REQUEST, "PRIVATE_INTEGRATION_BODY_CANARY").into_response();
        }
        if mode == "delay"
            && tokio::time::timeout(std::time::Duration::from_secs(10), self.release.notified())
                .await
                .is_err()
        {
            return StatusCode::GATEWAY_TIMEOUT.into_response();
        }
        if scm {
            if content {
                let bytes = std::fs::read(&self.config_path).expect("owned fixture config");
                return Json(json!({"encoding":"base64","content":base64::engine::general_purpose::STANDARD.encode(bytes)})).into_response();
            }
            let date = chrono::Utc::now().to_rfc3339();
            return if provider == "github" {
                Json(json!([{"sha":"fixture-github-commit","html_url":"https://github.com/fixture/github-edited/commit/fixture-github-commit","commit":{"message":"Fixture config update","author":{"name":"Fixture","date":date}}}])).into_response()
            } else {
                Json(json!([{"id":"fixture-gitlab-commit","title":"Fixture config update","message":"Fixture config update","author_name":"Fixture","committed_date":date,"web_url":"https://gitlab.com/fixture/gitlab-edited/-/commit/fixture-gitlab-commit"}])).into_response()
            };
        }
        let mut state = self.state.lock().await;
        if create {
            let ticket = if provider == "jira" {
                json!({"id":remote_id,"key":remote_id,"fields":{"summary":input.pointer("/fields/summary"),"description":input.pointer("/fields/description"),"status":{"name":"Open"}}})
            } else {
                json!({"id":remote_id,"identifier":remote_id,"title":input.pointer("/variables/input/title"),"description":description,"url":format!("https://linear.app/fixture/issue/{remote_id}"),"state":{"name":"Open"}})
            };
            state
                .tickets
                .entry(provider.into())
                .or_default()
                .push(ticket.clone());
            if mode == "unknown" {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "PRIVATE_INTEGRATION_BODY_CANARY",
                )
                    .into_response();
            }
            return if provider == "jira" {
                Json(json!({"id":remote_id,"key":remote_id})).into_response()
            } else {
                Json(json!({"data":{"issueCreate":{"success":true,"issue":ticket}}}))
                    .into_response()
            };
        }
        let rows = state.tickets.get(provider).cloned().unwrap_or_default();
        if provider == "jira" {
            Json(json!({"issues":rows})).into_response()
        } else {
            Json(json!({"data":{"team":{"issues":{"nodes":rows}}}})).into_response()
        }
    }
}
