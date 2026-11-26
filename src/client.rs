use anyhow::{Context, Result};
use reqwest::{Client, Method, RequestBuilder, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[derive(Clone)]
pub struct ApiClient {
    client: Client,
    base: Url,
    token: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Clone, Deserialize)]
pub struct RelayTask {
    pub task_id: String,
    #[serde(rename = "type")]
    pub task_type: String,
    pub revision: u64,
    pub attempt: u32,
    pub config_url: String,
    pub sha256: String,
}

#[derive(Deserialize)]
pub struct RelayConfig {
    pub revision: u64,
    pub sha256: String,
    pub config: String,
}

#[derive(Deserialize)]
pub struct RelayStatus {
    pub agent_id: String,
    pub desired_revision: u64,
}

impl ApiClient {
    pub fn new(server_url: &str, token: String, allow_insecure_http: bool) -> Result<Self> {
        let mut base = Url::parse(server_url).context("parse API base URL")?;
        if base.scheme() != "https" && !(base.scheme() == "http" && allow_insecure_http) {
            anyhow::bail!("API URL must use HTTPS unless insecure HTTP is explicitly enabled");
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let client = Client::builder().timeout(Duration::from_secs(50)).build()?;
        Ok(Self {
            client,
            base,
            token,
        })
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let url = self.base.join(path).context("join API URL")?;
        Ok(self.client.request(method, url).bearer_auth(&self.token))
    }

    async fn send<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let response = request.send().await.context("send API request")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let detail: String = body.chars().take(1000).collect();
            anyhow::bail!("API returned HTTP {status}: {detail}");
        }
        let envelope: Envelope<T> = response.json().await.context("parse API response")?;
        Ok(envelope.data)
    }

    pub async fn enroll(&self) -> Result<String> {
        let data: Value = self
            .send(
                self.request(Method::POST, "api/agent/v1/enroll")?
                    .json(&Value::Null),
            )
            .await?;
        data.get("agent_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("enrollment response omitted agent_id")
    }

    pub async fn status(&self) -> Result<RelayStatus> {
        self.send(self.request(Method::GET, "api/agent/v1/status")?)
            .await
    }

    pub async fn heartbeat<T: Serialize>(&self, body: &T) -> Result<Value> {
        self.send(
            self.request(Method::POST, "api/agent/v1/heartbeat")?
                .json(body),
        )
        .await
    }

    pub async fn next_task(&self, wait_seconds: u64) -> Result<Option<RelayTask>> {
        let request = self.request(
            Method::GET,
            &format!("api/agent/v1/tasks/next?wait={wait_seconds}"),
        )?;
        self.send::<Option<RelayTask>>(request).await
    }

    pub async fn acknowledge(&self, task: &RelayTask) -> Result<Value> {
        self.send(
            self.request(
                Method::POST,
                &format!("api/agent/v1/tasks/{}/ack", task.task_id),
            )?
            .json(&serde_json::json!({"attempt": task.attempt})),
        )
        .await
    }

    pub async fn download_config(&self, task: &RelayTask) -> Result<RelayConfig> {
        self.send(self.request(Method::GET, &task.config_url)?)
            .await
    }

    pub async fn result<T: Serialize>(&self, task_id: &str, body: &T) -> Result<Value> {
        self.send(
            self.request(
                Method::POST,
                &format!("api/agent/v1/tasks/{task_id}/result"),
            )?
            .json(body),
        )
        .await
    }
}
