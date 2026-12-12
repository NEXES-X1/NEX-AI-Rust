use anyhow::{anyhow, Context, Result};
use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use async_stream::stream;
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Multipart, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::{Aead, KeyInit}, XChaCha20Poly1305, XNonce};
use chrono::{Local, Utc};
use futures_util::StreamExt;
use rand::{rngs::OsRng, RngCore};
use reqwest::{header::{HeaderMap as ReqHeaderMap, HeaderName, HeaderValue as ReqHeaderValue}, Client, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    path::{Path as FsPath, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    fs,
    net::TcpListener,
    sync::{Mutex, OwnedMutexGuard, RwLock},
};
use tower_http::{services::ServeDir, trace::TraceLayer};
use uuid::Uuid;

const VERSION: &str = "8.0.0";
const MAX_JSON_BODY: usize = 16 * 1024 * 1024;
const MAX_MESSAGE_CHARS: usize = 120_000;
const MAX_SESSION_BYTES: usize = 20 * 1024 * 1024;
const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
const AUTH_COOKIE: &str = "nex_session";
const MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    store: Store,
    config: Arc<RwLock<AppConfig>>,
    sessions: Arc<RwLock<HashMap<String, LoginSession>>>,
    login_attempts: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    chat_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    http: Client,
    started: Instant,
}

#[derive(Clone)]
struct Store {
    root: PathBuf,
    key: Arc<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct AppConfig {
    auth: AuthConfig,
    models: Vec<ModelConfig>,
    api_keys: BTreeMap<String, Vec<ApiKey>>,
    settings: Value,
    active: Option<String>,
    active_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct AuthConfig {
    setup_done: bool,
    user_password_hash: String,
    admin_password_hash: String,
    require_user_password: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
#[serde(rename_all = "camelCase")]
struct ModelConfig {
    id: String,
    name: String,
    mid: String,
    provider: String,
    tier: String,
    vision: bool,
    image_gen: bool,
    logo: String,
    logo_ref: String,
    logo_asset_id: String,
    order: i64,
    max_output_tokens: i64,
    context_window: i64,
    input_price_per_million: f64,
    output_price_per_million: f64,
    price_currency: String,
    rpm: i64,
    rpd: i64,
    tpm: i64,
    tpd: i64,
    system_prompt: String,
    base_url: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct ApiKey {
    id: String,
    name: String,
    key: String,
}

#[derive(Clone)]
struct LoginSession {
    role: SessionRole,
    last_seen: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionRole { User, Admin }

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct ChatSession {
    id: String,
    title: String,
    ts: i64,
    msgs: Vec<Value>,
    pinned: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut api_keys = BTreeMap::new();
        for p in ["gemini", "anthropic", "openai", "groq", "openrouter", "mistral", "xai", "together", "huggingface", "custom"] {
            api_keys.insert(p.to_string(), Vec::new());
        }
        Self {
            auth: AuthConfig::default(), models: Vec::new(), api_keys,
            settings: json!({
                "theme":"dark", "systemPrompt":"", "aboutUser":"", "temperature":0.7,
                "maxTokens":2048, "contextWindow":10, "responseLanguage":"", "stream":"1",
                "autoTitle":"1", "loadingStyle":"dots", "tpmEnabled":false,
                "modelSelectionType":"split", "tierLabels":{"lite":"Lite","pro":"Pro","max":"Max"},
                "chatWidth":860, "messageFontSize":15, "userBubbleWidth":78,
                "ttsPlaybackRate":1.25, "webSearchEnabled":true, "modelOverrides":{}
            }),
            active: None, active_key: "auto".into(),
        }
    }
}
impl Default for AuthConfig {
    fn default() -> Self { Self { setup_done: false, user_password_hash: String::new(), admin_password_hash: String::new(), require_user_password: true } }
}
impl Default for ModelConfig {
    fn default() -> Self {
        Self { id:String::new(), name:String::new(), mid:String::new(), provider:"openai".into(), tier:"pro".into(), vision:false, image_gen:false,
            logo:String::new(), logo_ref:String::new(), logo_asset_id:String::new(), order:0, max_output_tokens:0, context_window:0,
            input_price_per_million:0.0, output_price_per_million:0.0, price_currency:"USD".into(), rpm:0, rpd:0, tpm:0, tpd:0,
            system_prompt:String::new(), base_url:String::new() }
    }
}
impl Default for ApiKey { fn default() -> Self { Self { id:String::new(), name:String::new(), key:String::new() } } }
impl Default for ChatSession { fn default() -> Self { Self { id:String::new(), title:"New Chat".into(), ts:0, msgs:Vec::new(), pinned:false } } }

impl Store {
    async fn new() -> Result<Self> {
        let root = PathBuf::from(std::env::var("NEX_DATA_DIR").unwrap_or_else(|_| "./nexai_data".into()));
        fs::create_dir_all(&root).await?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).await?; }
        let key = if let Ok(raw) = std::env::var("NEX_MASTER_KEY") {
            let decoded = hex_decode(&raw).context("NEX_MASTER_KEY must be 64 hexadecimal characters")?;
            if decoded.len() != 32 { return Err(anyhow!("NEX_MASTER_KEY must decode to exactly 32 bytes")); }
            let mut k = [0u8; 32]; k.copy_from_slice(&decoded); k
        } else {
            let path = root.join(".master_key");
            match fs::read(&path).await {
                Ok(bytes) if bytes.len() == 32 => { let mut k=[0u8;32]; k.copy_from_slice(&bytes); k }
                Ok(_) => return Err(anyhow!("The existing data master key is invalid. Restore the original key; do not overwrite it.")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut k=[0u8;32]; OsRng.fill_bytes(&mut k);
                    let mut opts = tokio::fs::OpenOptions::new(); opts.write(true).create_new(true);
                    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
                    let mut f = opts.open(&path).await?; use tokio::io::AsyncWriteExt; f.write_all(&k).await?; f.sync_all().await?;
                    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?; }
                    k
                }
                Err(e) => return Err(e.into()),
            }
        };
        Ok(Self { root, key: Arc::new(key) })
    }
    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| anyhow!("Invalid encryption key"))?;
        let mut nonce = [0u8; 24]; OsRng.fill_bytes(&mut nonce);
        let encrypted = cipher.encrypt(XNonce::from_slice(&nonce), plain).map_err(|_| anyhow!("Encryption failed"))?;
        let mut out = b"NXE1".to_vec(); out.extend_from_slice(&nonce); out.extend_from_slice(&encrypted); Ok(out)
    }
    fn decrypt(&self, raw: &[u8]) -> Result<Vec<u8>> {
        if raw.len() < 44 || &raw[..4] != b"NXE1" { return Err(anyhow!("Encrypted data header is invalid")); }
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| anyhow!("Invalid encryption key"))?;
        cipher.decrypt(XNonce::from_slice(&raw[4..28]), &raw[28..]).map_err(|_| anyhow!("Encrypted data failed authentication"))
    }
    fn path(&self, relative: &str) -> PathBuf { self.root.join(relative) }
    async fn read<T: DeserializeOwned>(&self, relative: &str) -> Result<Option<T>> {
        let path = self.path(relative);
        let raw = match fs::read(path).await { Ok(b)=>b, Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None), Err(e)=>return Err(e.into()) };
        let clear = self.decrypt(&raw)?;
        Ok(Some(serde_json::from_slice(&clear)?))
    }
    async fn write<T: Serialize>(&self, relative: &str, value: &T) -> Result<()> {
        let plain = serde_json::to_vec(value)?; let encrypted = self.encrypt(&plain)?; self.write_bytes(relative, &encrypted).await
    }
    async fn write_bytes(&self, relative: &str, bytes: &[u8]) -> Result<()> {
        let path = self.path(relative);
        if let Some(parent) = path.parent() { fs::create_dir_all(parent).await?; #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await?; } }
        let temp = path.with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
        fs::write(&temp, bytes).await?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).await?; }
        fs::rename(&temp, &path).await?;
        Ok(())
    }
    async fn read_encrypted_bytes(&self, relative: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(self.path(relative)).await {
            Ok(raw) => Ok(Some(self.decrypt(&raw)?)),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    async fn delete(&self, relative: &str) -> Result<()> {
        match fs::remove_file(self.path(relative)).await { Ok(())=>Ok(()), Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()), Err(e)=>Err(e.into()) }
    }
}

impl AppState {
    async fn persist_config(&self) -> Result<()> {
        let config = self.config.read().await.clone(); self.store.write("config.nxe", &config).await
    }
    async fn chat_guard(&self, sid: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut m=self.chat_locks.lock().await;
            m.retain(|_, lock| Arc::strong_count(lock) > 1);
            m.entry(sid.to_string()).or_insert_with(||Arc::new(Mutex::new(()))).clone()
        };
        lock.lock_owned().await
    }
    async fn load_chat(&self, sid: &str) -> Result<Option<ChatSession>> { self.store.read(&format!("sessions/{sid}.nxe")).await }
    async fn save_chat(&self, chat: &ChatSession) -> Result<()> {
        let bytes = serde_json::to_vec(chat)?; if bytes.len() > MAX_SESSION_BYTES { return Err(anyhow!("This chat is too large to save (20 MB limit).")); }
        self.store.write(&format!("sessions/{}.nxe", chat.id), chat).await
    }
    async fn authenticated(&self, headers: &HeaderMap, admin: bool) -> bool {
        let token = match cookie_value(headers, AUTH_COOKIE) { Some(t)=>t, None=>return false };
        let mut sessions=self.sessions.write().await;
        sessions.retain(|_,s|s.last_seen.elapsed().as_secs()<SESSION_TTL_SECS);
        if let Some(s)=sessions.get_mut(&token) {
            s.last_seen=Instant::now();
            if admin { s.role==SessionRole::Admin } else { s.role==SessionRole::User || s.role==SessionRole::Admin }
        } else { false }
    }
    async fn user_allowed(&self, headers: &HeaderMap) -> bool {
        let required=self.config.read().await.auth.require_user_password;
        !required || self.authenticated(headers,false).await
    }
}

fn json_response(value: Value, status: StatusCode) -> Response { (status, Json(value)).into_response() }
fn ok(value: Value) -> Response { json_response(value, StatusCode::OK) }
fn err(message: impl Into<String>, status: StatusCode) -> Response { json_response(json!({"error":message.into()}), status) }
fn cookie_value(headers: &HeaderMap, key: &str) -> Option<String> {
    let raw=headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').map(str::trim).find_map(|p| { let (k,v)=p.split_once('=')?; if k==key { Some(v.to_string()) } else {None} })
}
fn make_token() -> String { let mut b=[0u8;32]; OsRng.fill_bytes(&mut b); b.iter().map(|x|format!("{x:02x}")).collect() }
fn cookie_header(token: &str, secure: bool) -> HeaderValue {
    let mut s=format!("{AUTH_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}"); if secure {s.push_str("; Secure");} HeaderValue::from_str(&s).unwrap_or_else(|_|HeaderValue::from_static("nex_session=; Path=/; HttpOnly; SameSite=Lax"))
}
fn clear_cookie(secure: bool) -> HeaderValue {
    let mut s=format!("{AUTH_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"); if secure {s.push_str("; Secure");} HeaderValue::from_str(&s).unwrap()
}
fn is_secure(headers: &HeaderMap, uri: &Uri) -> bool {
    headers.get("x-forwarded-proto").and_then(|v|v.to_str().ok()).map(|v|v.eq_ignore_ascii_case("https")).unwrap_or_else(||uri.scheme_str()==Some("https"))
}
fn origin_ok(headers: &HeaderMap, uri: &Uri) -> bool {
    if headers.get("sec-fetch-site").and_then(|v|v.to_str().ok()).map(|s|s.eq_ignore_ascii_case("cross-site")).unwrap_or(false) { return false; }
    let origin=match headers.get(header::ORIGIN).and_then(|v|v.to_str().ok()) { Some(v)=>v, None=>return true };
    let parsed=match Url::parse(origin) { Ok(u)=>u, Err(_)=>return false };
    let host=headers.get(header::HOST).and_then(|v|v.to_str().ok()).unwrap_or("");
    let origin_host=match parsed.port() { Some(p)=>format!("{}:{p}",parsed.host_str().unwrap_or("")), None=>parsed.host_str().unwrap_or("").to_string() };
    let secure=is_secure(headers,uri);
    origin_host.eq_ignore_ascii_case(host) && parsed.scheme()==if secure {"https"} else {"http"}
}
fn hex_decode(s:&str)->Result<Vec<u8>> { if s.len()%2!=0 {return Err(anyhow!("Invalid hex length"));} (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(Into::into)).collect() }
fn password_pepper(store:&Store)->Result<String> {
    if let Ok(v)=std::env::var("NEX_PASSWORD_PEPPER") {
        if v.len()>=32 { return Ok(v); }
    }
    let path=store.path(".password_pepper");
    if let Ok(v)=std::fs::read_to_string(&path) {
        if v.trim().len()>=32 { return Ok(v.trim().to_string()); }
    }
    let mut bytes=[0u8;32]; OsRng.fill_bytes(&mut bytes);
    let generated=bytes.iter().map(|x|format!("{x:02x}")).collect::<String>();
    use std::io::Write;
    let mut options=std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    match options.open(&path) {
        Ok(mut file) => { file.write_all(generated.as_bytes())?; file.sync_all()?; Ok(generated) }
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists => {
            let existing=std::fs::read_to_string(&path)?;
            if existing.trim().len()<32 { Err(anyhow!("Password pepper file is invalid")) }
            else { Ok(existing.trim().to_string()) }
        }
        Err(e) => Err(e.into()),
    }
}
fn password_hash(password:&str, pepper:&str)->Result<String> {
    let material=format!("{password}:{pepper}"); let salt=SaltString::generate(&mut OsRng);
    Ok(Argon2::default().hash_password(material.as_bytes(),&salt).map_err(|e|anyhow!("Argon2 password hashing failed: {e}"))?.to_string())
}
fn password_verify(password:&str, pepper:&str, hash:&str)->bool {
    let material=format!("{password}:{pepper}");
    PasswordHash::new(hash).ok().map(|h|Argon2::default().verify_password(material.as_bytes(),&h).is_ok()).unwrap_or(false)
}
async fn password_hash_async(password:String, pepper:String)->Result<String> {
    tokio::task::spawn_blocking(move || password_hash(&password,&pepper))
        .await.map_err(|e|anyhow!("Password hashing worker failed: {e}"))?
}
async fn password_verify_async(password:String, pepper:String, hash:String)->bool {
    tokio::task::spawn_blocking(move || password_verify(&password,&pepper,&hash))
        .await.unwrap_or(false)
}
fn valid_password(p:&str)->bool { let n=p.chars().count(); (5..=128).contains(&n) }
fn sanitize_sid(s:&str)->Option<String> {
    if s.len()<8 || s.len()>64 || !s.chars().all(|c|c.is_ascii_alphanumeric()||c=='_'||c=='-') {None} else {Some(s.to_string())}
}
fn message_text(v:&Value)->String { v.get("content").and_then(Value::as_str).unwrap_or("").to_string() }
fn public_model(m:&ModelConfig)->Value {
    json!({"id":m.id,"name":m.name,"mid":m.mid,"provider":m.provider,"tier":m.tier,"vision":m.vision,"imageGen":m.image_gen,
        "logo":m.logo,"logoRef":m.logo_ref,"logoAssetId":m.logo_asset_id,"order":m.order,"maxOutputTokens":m.max_output_tokens,
        "contextWindow":m.context_window,"inputPricePerMillion":m.input_price_per_million,"outputPricePerMillion":m.output_price_per_million,
        "priceCurrency":m.price_currency,"rpm":m.rpm,"rpd":m.rpd,"tpm":m.tpm,"tpd":m.tpd,"baseUrl":m.base_url,"systemPrompt":m.system_prompt})
}
fn safe_provider(p:&str)->bool { matches!(p,"gemini"|"anthropic"|"openai"|"groq"|"openrouter"|"mistral"|"xai"|"together"|"huggingface"|"custom"|"puter"|"pollinations") }
fn provider_url(provider:&str, base_url:&str)->Result<String> {
    if provider=="gemini" {return Ok("https://generativelanguage.googleapis.com/v1beta/models".into());}
    if provider=="anthropic" {return Ok("https://api.anthropic.com/v1/messages".into());}
    let fixed=match provider {
        "openai"=>"https://api.openai.com/v1/chat/completions", "groq"=>"https://api.groq.com/openai/v1/chat/completions",
        "openrouter"=>"https://openrouter.ai/api/v1/chat/completions", "mistral"=>"https://api.mistral.ai/v1/chat/completions",
        "xai"=>"https://api.x.ai/v1/chat/completions", "together"=>"https://api.together.xyz/v1/chat/completions",
        "huggingface"=>"https://router.huggingface.co/v1/chat/completions", _=>""
    };
    if !base_url.trim().is_empty() {
        let parsed=Url::parse(base_url.trim()).map_err(|_|anyhow!("Custom provider URL is invalid"))?;
        if parsed.scheme()!="https" || parsed.host_str().is_none() || parsed.username()!="" || parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {return Err(anyhow!("Custom provider URLs must use HTTPS, contain no credentials, and have no query or fragment."));}
        let host=parsed.host_str().unwrap().to_ascii_lowercase();
        if host=="localhost" || host.ends_with(".local") || host.ends_with(".internal") || host.ends_with(".localhost") {return Err(anyhow!("Private network endpoints are blocked."));}
        if let Ok(ip)=host.parse::<IpAddr>() { if is_private_ip(ip) {return Err(anyhow!("Private network endpoints are blocked."));} }
        let path=parsed.path().trim_end_matches('/');
        return Ok(if path.ends_with("/chat/completions") {parsed.to_string()} else {format!("{}/chat/completions",base_url.trim_end_matches('/'))});
    }
    if fixed.is_empty() {return Err(anyhow!("This provider is not supported by the Rust server yet."));}
    Ok(fixed.into())
}
fn is_private_ip(ip:IpAddr)->bool { match ip { IpAddr::V4(v)=>v.is_private()||v.is_loopback()||v.is_link_local()||v.is_unspecified()||v.is_broadcast()||v.octets()[0]==0, IpAddr::V6(v)=>v.is_loopback()||v.is_unspecified()||v.is_unique_local()||v.is_unicast_link_local() } }
fn pick_model_key(cfg:&AppConfig, provider:&str, key_id:&str)->Option<ApiKey> {
    let keys=cfg.api_keys.get(provider)?;
    if key_id!=""&&key_id!="auto" { keys.iter().find(|k|k.id==key_id&&!k.key.is_empty()).cloned() }
    else { keys.iter().find(|k|!k.key.is_empty()).cloned() }
}
fn build_provider_body(provider:&str,mid:&str,messages:&[Value],system:&str,temperature:f64,max_tokens:u32,stream:bool)->Value {
    if provider=="gemini" {
        let contents:Vec<Value>=messages.iter().map(|m| {
            let role=m.get("role").and_then(Value::as_str).unwrap_or("user");
            let mut parts=Vec::new();
            if let (Some(img),Some(mime))=(m.get("image_b64").and_then(Value::as_str),m.get("image_mime").and_then(Value::as_str)) {
                parts.push(json!({"inlineData":{"mimeType":mime,"data":img}}));
            }
            parts.push(json!({"text":message_text(m)}));
            json!({"role":if role=="assistant" {"model"} else {"user"},"parts":parts})
        }).collect();
        let mut v=json!({"contents":contents,"generationConfig":{"temperature":temperature,"maxOutputTokens":max_tokens}});
        if !system.is_empty() {v["systemInstruction"]=json!({"parts":[{"text":system}]});}
        let _=mid; let _=stream; v
    } else if provider=="anthropic" {
        let msgs:Vec<Value>=messages.iter().map(|m| {
            let role=m.get("role").and_then(Value::as_str).unwrap_or("user");
            if let (Some(img),Some(mime))=(m.get("image_b64").and_then(Value::as_str),m.get("image_mime").and_then(Value::as_str)) {
                json!({"role":role,"content":[{"type":"image","source":{"type":"base64","media_type":mime,"data":img}},{"type":"text","text":message_text(m)}]})
            } else {json!({"role":role,"content":message_text(m)})}
        }).collect();
        let mut v=json!({"model":mid,"max_tokens":max_tokens,"messages":msgs,"stream":stream}); if !system.is_empty(){v["system"]=json!(system);} v
    } else {
        let mut msgs=Vec::new(); if !system.is_empty(){msgs.push(json!({"role":"system","content":system}));}
        for m in messages {
            let role=m.get("role").and_then(Value::as_str).unwrap_or("user");
            if let (Some(img),Some(mime))=(m.get("image_b64").and_then(Value::as_str),m.get("image_mime").and_then(Value::as_str)) {
                msgs.push(json!({"role":role,"content":[{"type":"image_url","image_url":{"url":format!("data:{mime};base64,{img}")}},{"type":"text","text":message_text(m)}]}));
            } else {msgs.push(json!({"role":role,"content":message_text(m)}));}
        }
        let mut v=json!({"model":mid,"messages":msgs,"temperature":temperature,"max_tokens":max_tokens,"stream":stream});
        if stream && provider!="groq" { v["stream_options"]=json!({"include_usage":true}); }
        v
    }
}
fn provider_headers(provider:&str,key:&str)->Result<ReqHeaderMap> {
    let mut h=ReqHeaderMap::new(); h.insert(header::CONTENT_TYPE,ReqHeaderValue::from_static("application/json"));
    if provider=="gemini" {h.insert(HeaderName::from_static("x-goog-api-key"),ReqHeaderValue::from_str(key)?);}
    else if provider=="anthropic" {h.insert(HeaderName::from_static("x-api-key"),ReqHeaderValue::from_str(key)?);h.insert(HeaderName::from_static("anthropic-version"),ReqHeaderValue::from_static("2023-06-01"));}
    else {h.insert(header::AUTHORIZATION,ReqHeaderValue::from_str(&format!("Bearer {key}"))?);}
    if provider=="openrouter" {h.insert(HeaderName::from_static("http-referer"),ReqHeaderValue::from_static("https://nex-ai.app"));h.insert(HeaderName::from_static("x-title"),ReqHeaderValue::from_static("NEX AI Rust Edition"));}
    Ok(h)
}
fn parse_provider_token(provider:&str, value:&Value)->Option<String> {
    let text=if provider=="gemini" {value.pointer("candidates.0.content.parts.0.text").and_then(Value::as_str)}
    else if provider=="anthropic" {value.pointer("delta.text").and_then(Value::as_str)}
    else {
        let content=value.pointer("choices.0.delta.content").or_else(||value.pointer("choices.0.message.content"));
        content.and_then(|v|v.as_str().map(str::to_string).or_else(||v.as_array().map(|parts|parts.iter().filter_map(|p|p.get("text").and_then(Value::as_str)).collect::<String>()))).map(|s|s)
    };
    text.map(str::to_string)
}
fn parse_provider_usage(provider:&str,value:&Value)->(u64,u64) {
    if provider=="gemini" {(value.pointer("usageMetadata.promptTokenCount").and_then(Value::as_u64).unwrap_or(0),value.pointer("usageMetadata.candidatesTokenCount").and_then(Value::as_u64).unwrap_or(0))}
    else if provider=="anthropic" {(value.pointer("usage.input_tokens").and_then(Value::as_u64).unwrap_or(0),value.pointer("usage.output_tokens").and_then(Value::as_u64).unwrap_or(0))}
    else {(value.pointer("usage.prompt_tokens").and_then(Value::as_u64).unwrap_or(0),value.pointer("usage.completion_tokens").and_then(Value::as_u64).unwrap_or(0))}
}
fn provider_error(v:&Value)->String { v.pointer("error.message").and_then(Value::as_str).or_else(||v.get("message").and_then(Value::as_str)).unwrap_or("The AI provider returned an error.").chars().take(500).collect() }
fn safe_title(text:&str)->String { let t=text.split_whitespace().collect::<Vec<_>>().join(" "); t.chars().take(72).collect::<String>().trim().to_string() }
fn count_tokens_rough(s:&str)->u64 { ((s.chars().count()+3)/4) as u64 }

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response=next.run(req).await;
    let h=response.headers_mut();
    h.insert("x-content-type-options",HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options",HeaderValue::from_static("DENY"));
    h.insert("referrer-policy",HeaderValue::from_static("strict-origin-when-cross-origin"));
    h.insert("permissions-policy",HeaderValue::from_static("camera=(self), microphone=(self), geolocation=(), payment=()"));
    h.insert("cross-origin-opener-policy",HeaderValue::from_static("same-origin"));
    h.insert("cross-origin-resource-policy",HeaderValue::from_static("same-origin"));
    if !h.contains_key(header::CACHE_CONTROL) { h.insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store")); }
    h.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline' https://js.puter.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' https: wss://generativelanguage.googleapis.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"));
    response
}

async fn index() -> Response { match fs::read_to_string("static/index.html").await { Ok(s)=>{ let mut r=Html(s).into_response(); r.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-cache")); r }, Err(_)=>err("NEX AI frontend is missing.",StatusCode::INTERNAL_SERVER_ERROR) } }
async fn admin_page() -> Response { match fs::read_to_string("static/admin.html").await { Ok(s)=>{ let mut r=Html(s).into_response(); r.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store")); r }, Err(_)=>err("NEX AI admin frontend is missing.",StatusCode::INTERNAL_SERVER_ERROR) } }

async fn main_api(State(state):State<AppState>, headers:HeaderMap, uri:Uri, req:axum::extract::Request) -> Response {
    if !origin_ok(&headers,&uri) {return err("Cross-site request blocked. Reload the app and try again.",StatusCode::FORBIDDEN);}
    let (_parts,body)=req.into_parts();
    let raw=match axum::body::to_bytes(body,MAX_JSON_BODY).await {Ok(b)=>b,Err(_)=>return err("Request body is too large or could not be read.",StatusCode::PAYLOAD_TOO_LARGE)};
    let payload:Value=match serde_json::from_slice(&raw) {Ok(v)=>v,Err(_)=>return err("Invalid JSON request body.",StatusCode::BAD_REQUEST)};
    dispatch(state,headers,uri,payload).await
}

async fn dispatch(state:AppState,headers:HeaderMap,uri:Uri,b:Value)->Response {
    let action=b.get("action").and_then(Value::as_str).unwrap_or("");
    let secure=is_secure(&headers,&uri);
    let cfg_snapshot=state.config.read().await.clone();
    match action {
        "setup_status"=>ok(json!({"setupDone":cfg_snapshot.auth.setup_done})),
        "setup_create"=>{
            let user=b.get("userPassword").and_then(Value::as_str).unwrap_or(""); let admin=b.get("adminPassword").and_then(Value::as_str).unwrap_or("");
            if !valid_password(user)||!valid_password(admin){return err("Both passwords must be between 5 and 128 characters.",StatusCode::BAD_REQUEST);}
            let pepper=match password_pepper(&state.store){Ok(p)=>p,Err(_)=>return err("Secure password storage could not be initialized.",StatusCode::INTERNAL_SERVER_ERROR)};
            let uh=match password_hash_async(user.to_string(),pepper.clone()).await{Ok(x)=>x,Err(_)=>return err("Could not hash the user password securely.",StatusCode::INTERNAL_SERVER_ERROR)};
            let ah=match password_hash_async(admin.to_string(),pepper.clone()).await{Ok(x)=>x,Err(_)=>return err("Could not hash the admin password securely.",StatusCode::INTERNAL_SERVER_ERROR)};
            {
                let mut c=state.config.write().await;
                if c.auth.setup_done{return err("Setup already completed.",StatusCode::FORBIDDEN);}
                c.auth.setup_done=true;c.auth.user_password_hash=uh;c.auth.admin_password_hash=ah;c.auth.require_user_password=true;
            }
            if state.persist_config().await.is_err(){return err("Setup could not be saved to encrypted storage.",StatusCode::INSUFFICIENT_STORAGE);}
            let token=make_token();state.sessions.write().await.insert(token.clone(),LoginSession{role:SessionRole::Admin,last_seen:Instant::now()});
            let mut r=ok(json!({"ok":true}));r.headers_mut().insert(header::SET_COOKIE,cookie_header(&token,secure));r
        },
        "check_session"=>{
            let authed=state.user_allowed(&headers).await;
            ok(json!({"authed":authed,"setupDone":cfg_snapshot.auth.setup_done,"loginRequired":cfg_snapshot.auth.require_user_password}))
        },
        "user_login"|"admin_login"=>{
            let admin=action=="admin_login";let ip=client_ip(&headers);
            {let mut attempts=state.login_attempts.lock().await;let a=attempts.entry(ip.clone()).or_default();a.retain(|t|t.elapsed()<Duration::from_secs(600));if a.len()>=8{return err("Too many failed attempts. Try again in 10 minutes.",StatusCode::TOO_MANY_REQUESTS);}}
            if !cfg_snapshot.auth.setup_done{return err("App not set up yet. Open the Admin Control Panel first.",StatusCode::FORBIDDEN);}
            let pw=b.get("password").and_then(Value::as_str).unwrap_or("");
            let hash=if admin{&cfg_snapshot.auth.admin_password_hash}else{&cfg_snapshot.auth.user_password_hash};
            let pepper=match password_pepper(&state.store){Ok(p)=>p,Err(_)=>return err("Secure password verification is unavailable.",StatusCode::INTERNAL_SERVER_ERROR)};
            if !password_verify_async(pw.to_string(),pepper,hash.clone()).await{let mut attempts=state.login_attempts.lock().await;attempts.entry(ip).or_default().push(Instant::now());return err("Wrong password",StatusCode::UNAUTHORIZED);}
            state.login_attempts.lock().await.remove(&ip);
            let token=make_token();state.sessions.write().await.insert(token.clone(),LoginSession{role:if admin{SessionRole::Admin}else{SessionRole::User},last_seen:Instant::now()});
            let mut r=ok(json!({"ok":true}));r.headers_mut().insert(header::SET_COOKIE,cookie_header(&token,secure));r
        },
        "user_logout"|"admin_logout"=>{
            if let Some(t)=cookie_value(&headers,AUTH_COOKIE){state.sessions.write().await.remove(&t);}
            let mut r=ok(json!({"ok":true}));r.headers_mut().insert(header::SET_COOKIE,clear_cookie(secure));r
        },
        "admin_init"=>{
            if !state.authenticated(&headers,true).await{return err("Admin session expired.",StatusCode::UNAUTHORIZED);}
            let c=state.config.read().await.clone();
            let keys=public_keys(&c);let (storage,_)=storage_stats(&state.store.root).await;
            ok(json!({"models":c.models,"apiKeys":keys,"settings":c.settings,"auth":{"requireUserPassword":c.auth.require_user_password,"userPasswordSet":!c.auth.user_password_hash.is_empty()},"storage":storage,"version":VERSION}))
        },
        "init"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            let c=state.config.read().await.clone();let models:Vec<Value>=c.models.iter().map(public_model).collect();let keys=public_keys(&c);
            let sessions=if b.get("lite").and_then(Value::as_bool).unwrap_or(false){Vec::new()}else{list_chat_rows(&state).await};
            let (storage,_)=storage_stats(&state.store.root).await;
            let mut settings=c.settings.clone();
            if let Some(obj)=settings.as_object_mut(){obj.entry("theme").or_insert(json!("dark"));obj.entry("temperature").or_insert(json!(0.7));obj.entry("maxTokens").or_insert(json!(2048));obj.entry("contextWindow").or_insert(json!(10));obj.entry("webSearchEnabled").or_insert(json!(true));}
            ok(json!({"models":models,"apiKeys":keys,"settings":settings,"sessions":sessions,"storage":storage,"ttsVoices":{"gemini":[],"openai":[]},"active":c.active,"activeKey":c.active_key,"tts":{"enabled":false,"configured":false,"hasApiKey":false},"now_date":Local::now().format("%Y-%m-%d").to_string(),"now_month":Local::now().format("%Y-%m").to_string()}))
        },
        "save_user_settings"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            let incoming=b.get("settings").and_then(Value::as_object).cloned().unwrap_or_default();
            let allowed=["theme","systemPrompt","aboutUser","temperature","maxTokens","contextWindow","responseLanguage","stream","autoTitle","loadingStyle","tpmEnabled","chatWidth","messageFontSize","userBubbleWidth","ttsPlaybackRate","webSearchEnabled","ttsVoice","ttsModel","ttsEnabled","ttsKeyId","modelSelectionType","tierLabels","modelOverrides"];
            {let mut c=state.config.write().await;if !c.settings.is_object(){c.settings=json!({});}let o=c.settings.as_object_mut().unwrap();for k in allowed{if let Some(v)=incoming.get(k){o.insert(k.to_string(),v.clone());}}}
            if state.persist_config().await.is_err(){return err("Settings could not be saved.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))
        },
        "new_session"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            let id=Uuid::new_v4().simple().to_string();let ts=Utc::now().timestamp();let chat=ChatSession{id:id.clone(),title:"New Chat".into(),ts,msgs:Vec::new(),pinned:false};
            if state.save_chat(&chat).await.is_err(){return err("Could not create a chat. Check server storage permissions.",StatusCode::INSUFFICIENT_STORAGE);}
            ok(json!({"id":id,"title":"New Chat","ts":ts,"msg_count":0,"pinned":false,"locked":false,"vaulted":false}))
        },
        "list_sessions"=>{if !state.user_allowed(&headers).await{return need_login();}ok(json!({"sessions":list_chat_rows(&state).await}))},
        "load_session"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            let sid=match b.get("sid").and_then(Value::as_str).and_then(sanitize_sid){Some(s)=>s,None=>return err("Invalid chat id",StatusCode::BAD_REQUEST)};
            match state.load_chat(&sid).await{Ok(Some(mut c))=>ok(json!({"id":c.id,"title":c.title,"ts":c.ts,"msgs":c.msgs,"pinned":c.pinned,"locked":false,"vaulted":false})),Ok(None)=>err("Chat not found.",StatusCode::NOT_FOUND),Err(_)=>err("Chat data could not be decrypted or read.",StatusCode::INTERNAL_SERVER_ERROR)}
        },
        "append_msg"|"update_msg"|"truncate_session"|"rename_session"|"pin_session"|"delete_session"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            mutate_chat(&state,&b,action).await
        },
        "storage_stats"=>{if !state.user_allowed(&headers).await{return need_login();}let (s,_)=storage_stats(&state.store.root).await;ok(json!({"storage":s}))},
        "sync"=>{if !state.user_allowed(&headers).await{return need_login();}ok(json!({"ok":true,"pending":0}))},
        "usage_live"|"get_tokens"=>{if !state.user_allowed(&headers).await{return need_login();}ok(json!({"today":{"input":0,"output":0,"calls":0},"by_model":[],"by_key":[],"logs":[],"logs_total":0,"daily":{},"monthly":{},"total_calls":0}))},
        "chat"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            chat_nonstream(&state,&b).await
        },
        "stream"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            chat_stream(&state,&b).await
        },
        "admin_add_model"|"admin_update_model"|"admin_remove_model"|"admin_reorder_models"|"admin_add_key"|"admin_remove_key"|"admin_save_settings"|"admin_change_user_password"|"admin_change_admin_password"|"admin_set_login_required"|"admin_reset_all"=>{
            if !state.authenticated(&headers,true).await{return err("Admin session expired.",StatusCode::UNAUTHORIZED);}
            admin_mutation(&state,&b,action).await
        },
        "admin_get_stats"=>{
            if !state.authenticated(&headers,true).await{return err("Admin session expired.",StatusCode::UNAUTHORIZED);}
            let (storage,used)=storage_stats(&state.store.root).await;ok(json!({"today":{"input":0,"output":0,"calls":0},"by_model":[],"by_key":[],"logs":[],"logs_total":0,"daily":{},"monthly":{},"total_calls":0,"storage":storage,"disk_bytes":used}))
        },
        "search"|"plan_search"|"img_search"|"scrape"|"scrape_get"|"image_gen"|"library"|"tts"|"gemini_live_token"|"vault_status"|"vault_create"|"vault_unlock"|"vault_lock"|"vault_move_session"|"lock_session"|"unlock_session"=>{
            if !state.user_allowed(&headers).await{return need_login();}
            let note=match action{"vault_status"=>json!({"exists":false,"opened":false}),"storage_stats"=>json!({"storage":storage_stats(&state.store.root).await.0}),_=>json!({"error":format!("{action} is not yet included in the Rust migration. Chat, encrypted history, authentication and provider streaming are available.")})};
            if action=="vault_status"{ok(note)}else{json_response(note,StatusCode::NOT_IMPLEMENTED)}
        },
        "admin_b2_bandwidth"|"admin_b2_wipe"|"admin_b2_account_add"|"admin_b2_account_remove"|"admin_storage_test"|"admin_storage_save"|"admin_model_image_list"|"admin_upload_model_image"|"admin_delete_model_image"|"admin_save_tts"=>{
            if !state.authenticated(&headers,true).await{return err("Admin session expired.",StatusCode::UNAUTHORIZED);}
            err("This PHP-specific storage/media module has not yet been migrated to Rust.",StatusCode::NOT_IMPLEMENTED)
        },
        _=>err("Unknown action",StatusCode::BAD_REQUEST),
    }
}

fn need_login()->Response { json_response(json!({"error":"Session expired. Please log in again.","need_login":true}),StatusCode::UNAUTHORIZED) }
fn client_ip(h:&HeaderMap)->String { h.get("x-forwarded-for").and_then(|v|v.to_str().ok()).and_then(|s|s.split(',').next()).map(str::trim).filter(|s|!s.is_empty()).unwrap_or("unknown").chars().take(80).collect() }
fn public_keys(c:&AppConfig)->Value { let mut map=Map::new();for (provider,keys) in &c.api_keys{map.insert(provider.clone(),Value::Array(keys.iter().map(|k|json!({"id":k.id,"name":k.name,"hasKey":!k.key.is_empty()})).collect()));}Value::Object(map) }

async fn list_chat_rows(state:&AppState)->Vec<Value> {
    let dir=state.store.path("sessions");let mut out=Vec::new();let mut rd=match fs::read_dir(dir).await{Ok(r)=>r,Err(_)=>return out};
    while let Ok(Some(ent))=rd.next_entry().await {
        let name=ent.file_name().to_string_lossy().to_string();if !name.ends_with(".nxe"){continue;}let sid=name.trim_end_matches(".nxe");if sanitize_sid(sid).is_none(){continue;}
        if let Ok(Some(c))=state.load_chat(sid).await{out.push(json!({"id":c.id,"title":c.title,"ts":c.ts,"msg_count":c.msgs.len(),"pinned":c.pinned,"locked":false,"vaulted":false}));}
    }
    out.sort_by(|a,b|b["pinned"].as_bool().unwrap_or(false).cmp(&a["pinned"].as_bool().unwrap_or(false)).then_with(||b["ts"].as_i64().unwrap_or(0).cmp(&a["ts"].as_i64().unwrap_or(0))));out
}

async fn mutate_chat(state:&AppState,b:&Value,action:&str)->Response {
    let sid=match b.get("sid").and_then(Value::as_str).and_then(sanitize_sid){Some(s)=>s,None=>return err("Invalid chat id",StatusCode::BAD_REQUEST)};
    let _guard=state.chat_guard(&sid).await;
    if action=="delete_session" {return match state.store.delete(&format!("sessions/{sid}.nxe")).await{Ok(())=>ok(json!({"ok":true,"storage":storage_stats(&state.store.root).await.0})),Err(_)=>err("Could not delete chat.",StatusCode::INTERNAL_SERVER_ERROR)};}
    let mut chat=match state.load_chat(&sid).await{Ok(Some(c))=>c,Ok(None)=>return err("Chat not found.",StatusCode::NOT_FOUND),Err(_)=>return err("Chat could not be read.",StatusCode::INTERNAL_SERVER_ERROR)};
    match action {
        "append_msg"=>{
            let role=b.get("role").and_then(Value::as_str).unwrap_or("user");if role!="user"&&role!="assistant"{return err("Invalid message role.",StatusCode::BAD_REQUEST);}
            let content=b.get("content").and_then(Value::as_str).unwrap_or("");if content.chars().count()>MAX_MESSAGE_CHARS{return err("Message is too long.",StatusCode::PAYLOAD_TOO_LARGE);}
            let mut msg=Map::new();msg.insert("role".into(),json!(role));msg.insert("content".into(),json!(content));msg.insert("ts".into(),json!(Utc::now().timestamp()));
            for k in ["type","image_b64","image_mime","image_name","scrape_urls","scrape_source","scrape_title","scrape_text","scrape_id","scrape_stats","attachments","images","query","bookmarked","search_results","input_tok","output_tok","caption"]{if let Some(v)=b.get(k){msg.insert(k.to_string(),v.clone());}}
            if chat.title=="New Chat"{let title=safe_title(b.get("set_title").and_then(Value::as_str).unwrap_or(content));if !title.is_empty(){chat.title=title;}}
            chat.msgs.push(Value::Object(msg));chat.ts=Utc::now().timestamp();
        },
        "update_msg"=>{
            let idx=b.get("idx").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;if idx>=chat.msgs.len(){return err("Message not found.",StatusCode::NOT_FOUND);}
            if let Some(c)=b.get("content"){if !c.is_string(){return err("Message content must be text.",StatusCode::BAD_REQUEST);}chat.msgs[idx]["content"]=c.clone();}
            if let Some(v)=b.get("bookmarked"){chat.msgs[idx]["bookmarked"]=v.clone();}chat.ts=Utc::now().timestamp();
        },
        "truncate_session"=>{let idx=b.get("idx").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;if idx==usize::MAX{return err("Invalid history length.",StatusCode::BAD_REQUEST);}chat.msgs.truncate(idx.min(chat.msgs.len()));chat.ts=Utc::now().timestamp();},
        "rename_session"=>{let t=safe_title(b.get("title").and_then(Value::as_str).unwrap_or(""));chat.title=if t.is_empty(){"Chat".into()}else{t};chat.ts=Utc::now().timestamp();},
        "pin_session"=>{chat.pinned=!chat.pinned;chat.ts=Utc::now().timestamp();},
        _=>{}
    }
    if let Err(e)=state.save_chat(&chat).await{return err(format!("Could not save chat: {}",e),StatusCode::INSUFFICIENT_STORAGE);}
    if action=="pin_session"{ok(json!({"ok":true,"pinned":chat.pinned,"storage":storage_stats(&state.store.root).await.0}))}
    else{ok(json!({"ok":true,"title":chat.title,"storage":storage_stats(&state.store.root).await.0}))}
}

async fn admin_mutation(state:&AppState,b:&Value,action:&str)->Response {
    match action {
        "admin_add_model"|"admin_update_model"=>{
            let mut model=if action=="admin_update_model" {
                let id=b.get("id").and_then(Value::as_str).unwrap_or("");let c=state.config.read().await;c.models.iter().find(|m|m.id==id).cloned().unwrap_or_default()
            }else{ModelConfig::default()};
            if action=="admin_update_model"&&model.id.is_empty(){return err("Model not found.",StatusCode::NOT_FOUND);}
            if action=="admin_add_model"{model.id=format!("m_{}",Uuid::new_v4().simple());model.order=state.config.read().await.models.len() as i64;}
            macro_rules! setstr {($field:ident,$key:literal)=>{if let Some(v)=b.get($key).and_then(Value::as_str){model.$field=v.trim().to_string();}}}
            setstr!(name,"name");setstr!(mid,"mid");setstr!(provider,"provider");setstr!(tier,"tier");setstr!(logo,"logo");setstr!(logo_ref,"logoRef");setstr!(system_prompt,"systemPrompt");setstr!(base_url,"baseUrl");setstr!(price_currency,"priceCurrency");
            if let Some(v)=b.get("vision").and_then(Value::as_bool){model.vision=v;}if let Some(v)=b.get("imageGen").and_then(Value::as_bool){model.image_gen=v;}
            if let Some(v)=b.get("maxOutputTokens").and_then(Value::as_i64){model.max_output_tokens=v.max(0).min(200000);}if let Some(v)=b.get("contextWindow").and_then(Value::as_i64){model.context_window=v.max(0).min(500);}
            if let Some(v)=b.get("inputPricePerMillion").and_then(Value::as_f64){model.input_price_per_million=v.max(0.0);}if let Some(v)=b.get("outputPricePerMillion").and_then(Value::as_f64){model.output_price_per_million=v.max(0.0);}
            if model.name.is_empty()||model.mid.is_empty()||!safe_provider(&model.provider){return err("Model name, model ID and a supported provider are required.",StatusCode::BAD_REQUEST);}
            if model.provider=="custom"&&model.base_url.is_empty(){return err("A custom provider requires an HTTPS base URL.",StatusCode::BAD_REQUEST);}
            if !model.base_url.is_empty(){if let Err(e)=provider_url("custom",&model.base_url){return err(e.to_string(),StatusCode::BAD_REQUEST);}}
            {let mut c=state.config.write().await;if action=="admin_add_model"{c.models.push(model.clone());if c.active.is_none(){c.active=Some(model.id.clone());}}else if let Some(m)=c.models.iter_mut().find(|m|m.id==model.id){*m=model.clone();}}
            if state.persist_config().await.is_err(){return err("Could not save model settings.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true,"model":public_model(&model)}))
        },
        "admin_remove_model"=>{let id=b.get("id").and_then(Value::as_str).unwrap_or("");{let mut c=state.config.write().await;c.models.retain(|m|m.id!=id);if c.active.as_deref()==Some(id){c.active=c.models.first().map(|m|m.id.clone());}}if state.persist_config().await.is_err(){return err("Could not save model changes.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))},
        "admin_reorder_models"=>{let ids=b.get("ids").and_then(Value::as_array).cloned().unwrap_or_default();let mut c=state.config.write().await;for (i,id) in ids.iter().enumerate(){if let Some(m)=c.models.iter_mut().find(|m|m.id==id.as_str().unwrap_or("")){m.order=i as i64;}}c.models.sort_by_key(|m|m.order);drop(c);if state.persist_config().await.is_err(){return err("Could not save model order.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))},
        "admin_add_key"=>{let provider=b.get("provider").and_then(Value::as_str).unwrap_or("");let key=b.get("key").and_then(Value::as_str).unwrap_or("").trim();let name=b.get("name").and_then(Value::as_str).unwrap_or("API key").trim();if !safe_provider(provider)||provider=="puter"||provider=="pollinations"||key.len()<8||key.len()>1000{return err("Choose a supported provider and enter a valid API key.",StatusCode::BAD_REQUEST);}let k=ApiKey{id:format!("k_{}",Uuid::new_v4().simple()),name:name.chars().take(80).collect(),key:key.to_string()};{let mut c=state.config.write().await;c.api_keys.entry(provider.into()).or_default().push(k.clone());}if state.persist_config().await.is_err(){return err("Could not save the API key.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true,"id":k.id}))},
        "admin_remove_key"=>{let provider=b.get("provider").and_then(Value::as_str).unwrap_or("");let id=b.get("id").and_then(Value::as_str).unwrap_or("");{let mut c=state.config.write().await;if let Some(keys)=c.api_keys.get_mut(provider){keys.retain(|k|k.id!=id);}}if state.persist_config().await.is_err(){return err("Could not remove the API key.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))},
        "admin_save_settings"=>{let incoming=b.get("settings").cloned().unwrap_or_else(||json!({}));if !incoming.is_object(){return err("Invalid settings.",StatusCode::BAD_REQUEST);}let mut c=state.config.write().await;c.settings=incoming;drop(c);if state.persist_config().await.is_err(){return err("Could not save settings.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))},
        "admin_set_login_required"=>{let req=b.get("required").and_then(Value::as_bool).unwrap_or(true);state.config.write().await.auth.require_user_password=req;if state.persist_config().await.is_err(){return err("Could not save security settings.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true,"required":req}))},
        "admin_change_user_password"|"admin_change_admin_password"=>{
            let next=b.get("newPassword").and_then(Value::as_str).unwrap_or("");if !valid_password(next){return err("Password must contain between 5 and 128 characters.",StatusCode::BAD_REQUEST);}
            let pepper=match password_pepper(&state.store){Ok(p)=>p,Err(_)=>return err("Password security is unavailable.",StatusCode::INTERNAL_SERVER_ERROR)};
            if action=="admin_change_admin_password"{let current=b.get("currentPassword").and_then(Value::as_str).unwrap_or("");let old=state.config.read().await.auth.admin_password_hash.clone();if !password_verify_async(current.to_string(),pepper.clone(),old).await{return err("Current admin password is incorrect.",StatusCode::UNAUTHORIZED);}}
            let hash=match password_hash_async(next.to_string(),pepper).await{Ok(h)=>h,Err(_)=>return err("Could not hash password securely.",StatusCode::INTERNAL_SERVER_ERROR)};
            {let mut c=state.config.write().await;if action=="admin_change_user_password"{c.auth.user_password_hash=hash;}else{c.auth.admin_password_hash=hash;}}
            if state.persist_config().await.is_err(){return err("Could not save the new password.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))
        },
        "admin_reset_all"=>{let mut c=state.config.write().await;c.models.clear();for keys in c.api_keys.values_mut(){keys.clear();}c.active=None;drop(c);if state.persist_config().await.is_err(){return err("Could not reset app data.",StatusCode::INSUFFICIENT_STORAGE);}ok(json!({"ok":true}))},
        _=>err("Unsupported admin action.",StatusCode::NOT_IMPLEMENTED)
    }
}

async fn chat_nonstream(state:&AppState,b:&Value)->Response {
    let setup=match prepare_chat_request(state,b).await{Ok(v)=>v,Err((m,s))=>return err(m,s)};
    let (model,key,headers,url,body)=setup;
    let response=match state.http.post(url).headers(headers).json(&body).send().await{Ok(r)=>r,Err(_)=>return err("Could not connect to the AI provider. Check the key and provider status.",StatusCode::BAD_GATEWAY)};
    let status=response.status();let raw=match response.text().await{Ok(s)=>s,Err(_)=>String::new()};let value:Value=serde_json::from_str(&raw).unwrap_or_else(|_|json!({}));
    if !status.is_success(){return err(provider_error(&value),if status==StatusCode::TOO_MANY_REQUESTS{StatusCode::TOO_MANY_REQUESTS}else{StatusCode::BAD_GATEWAY});}
    let content=if model.provider=="gemini"{value.pointer("candidates.0.content.parts.0.text").and_then(Value::as_str).unwrap_or("").to_string()}else if model.provider=="anthropic"{value.pointer("content.0.text").and_then(Value::as_str).unwrap_or("").to_string()}else{value.pointer("choices.0.message.content").and_then(Value::as_str).unwrap_or("").to_string()};
    if content.is_empty(){return err("The AI provider returned an empty response.",StatusCode::BAD_GATEWAY);}
    let (it,ot)=parse_provider_usage(&model.provider,&value);let persisted=persist_assistant(state,b,content.clone(),it,ot).await;
    ok(json!({"content":content,"input_tok":it,"output_tok":ot,"persisted":persisted,"model":model.name,"key":key.name}))
}

async fn prepare_chat_request(state:&AppState,b:&Value)->std::result::Result<(ModelConfig,ApiKey,ReqHeaderMap,String,Value),(String,StatusCode)> {
    let model_id=b.get("model_id").and_then(Value::as_str).unwrap_or("");
    let cfg=state.config.read().await.clone();let model=match cfg.models.iter().find(|m|m.id==model_id){Some(m)=>m.clone(),None=>return Err(("Model not found. Add it in the Admin Control Panel.".into(),StatusCode::NOT_FOUND))};
    let provider=model.provider.as_str();if !safe_provider(provider)||provider=="puter"||provider=="pollinations"{return Err(("This model is handled by the browser or is not supported by the Rust server.".into(),StatusCode::NOT_IMPLEMENTED));}
    let key_id=b.get("key_id").and_then(Value::as_str).unwrap_or("auto");let key=match pick_model_key(&cfg,provider,key_id){Some(k)=>k,None=>return Err(("No API key configured for this model yet. Add one in Admin settings.".into(),StatusCode::BAD_REQUEST))};
    let messages=b.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();if messages.is_empty()||messages.len()>200{return Err(("The conversation is empty or contains too many messages.".into(),StatusCode::BAD_REQUEST));}
    for m in &messages {
        let role=m.get("role").and_then(Value::as_str).unwrap_or("");if !matches!(role,"user"|"assistant"|"system"){return Err(("Invalid message role in conversation.".into(),StatusCode::BAD_REQUEST));}
        if message_text(m).chars().count()>MAX_MESSAGE_CHARS{return Err(("A chat message is too long.".into(),StatusCode::PAYLOAD_TOO_LARGE));}
        if let Some(img)=m.get("image_b64").and_then(Value::as_str){if img.len()>11*1024*1024||B64.decode(img).is_err(){return Err(("Image attachment is invalid or too large.".into(),StatusCode::BAD_REQUEST));}}
    }
    let system_app=cfg.settings.get("systemPrompt").and_then(Value::as_str).unwrap_or("");let about=cfg.settings.get("aboutUser").and_then(Value::as_str).unwrap_or("");
    let mut sys=String::new();for s in [system_app,about,model.system_prompt.as_str()]{if !s.trim().is_empty(){if !sys.is_empty(){sys.push_str("\n\n");}sys.push_str(s.trim());}}
    if let Some(lang)=cfg.settings.get("responseLanguage").and_then(Value::as_str){if !lang.trim().is_empty(){sys.push_str(&format!("\n\nRespond in {}.",lang.trim()));}}
    let temperature=cfg.settings.get("temperature").and_then(Value::as_f64).unwrap_or(0.7).clamp(0.0,2.0);
    let max_tokens=b.get("max_tokens").and_then(Value::as_u64).map(|v|v.min(200_000) as u32).unwrap_or_else(||model.max_output_tokens.max(0).min(200_000) as u32).max(1);
    let url=provider_url(provider,&model.base_url).map_err(|e|(e.to_string(),StatusCode::BAD_REQUEST))?;
    let stream=b.get("action").and_then(Value::as_str)==Some("stream");let mut full_url=url.clone();
    if provider=="gemini"{full_url=format!("https://generativelanguage.googleapis.com/v1beta/models/{}:{}{}",url_encode_path(&model.mid),if stream{"streamGenerateContent"}else{"generateContent"},if stream{"?alt=sse"}else{""});}
    let body=build_provider_body(provider,&model.mid,&messages,&sys,temperature,max_tokens,stream);
    let headers=provider_headers(provider,&key.key).map_err(|_|("Could not build secure provider request headers.".into(),StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((model,key,headers,full_url,body))
}
fn url_encode_path(s:&str)->String {
    s.as_bytes().iter().map(|b|if b.is_ascii_alphanumeric()||matches!(*b,b'-'|b'_'|b'.'){(*b as char).to_string()}else{format!("%{:02X}", *b)}).collect()
}

async fn persist_assistant(state:&AppState,b:&Value,content:String,input:u64,output:u64)->bool {
    if !b.get("persist_reply").and_then(Value::as_bool).unwrap_or(false){return false;}
    let Some(sid)=b.get("sid").and_then(Value::as_str).and_then(sanitize_sid) else{return false;};
    let _guard=state.chat_guard(&sid).await;
    let mut chat=match state.load_chat(&sid).await{Ok(Some(c))=>c,_=>return false};
    chat.msgs.push(json!({"role":"assistant","content":content,"ts":Utc::now().timestamp(),"input_tok":input,"output_tok":output}));chat.ts=Utc::now().timestamp();state.save_chat(&chat).await.is_ok()
}
async fn chat_stream(state:&AppState,b:&Value)->Response {
    let (model,_key,headers,url,body)=match prepare_chat_request(state,b).await{Ok(v)=>v,Err((m,s))=>return err(m,s)};
    let upstream=match state.http.post(url).headers(headers).json(&body).send().await{Ok(r)=>r,Err(_)=>return err("Could not connect to the AI provider. Check the key and provider status.",StatusCode::BAD_GATEWAY)};
    let status=upstream.status();let provider=model.provider.clone();let st=state.clone();let payload=b.clone();
    let stream=stream! {
        let mut full=String::new();let mut usage_in=0u64;let mut usage_out=0u64;let mut failed=false;
        if !status.is_success(){let body=upstream.text().await.unwrap_or_default();let value:Value=serde_json::from_str(&body).unwrap_or_else(|_|json!({}));let message=provider_error(&value);let out=json!({"error":message});yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",out)));failed=true;}
        else {
            let mut source=upstream.bytes_stream();let mut buf=String::new();
            while let Some(part)=source.next().await {
                let chunk=match part{Ok(x)=>x,Err(e)=>{let out=json!({"error":format!("Provider stream interrupted: {}",e)});yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",out)));failed=true;break;}};
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(pos)=buf.find('\n') {
                    let line=buf[..pos].trim().to_string();buf.drain(..=pos);
                    let Some(data)=line.strip_prefix("data:") else{continue;};let raw=data.trim();if raw.is_empty(){continue;}if raw=="[DONE]"{continue;}
                    let value:Value=match serde_json::from_str(raw){Ok(v)=>v,Err(_)=>continue};
                    if value.get("error").is_some(){let message=provider_error(&value);yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",json!({"error":message}))));failed=true;break;}
                    let (i,o)=parse_provider_usage(&provider,&value);if i>0{usage_in=i;}if o>0{usage_out=o;}
                    if let Some(token)=parse_provider_token(&provider,&value){
                        if !token.is_empty(){
                            if full.chars().count().saturating_add(token.chars().count())>MAX_MESSAGE_CHARS {
                                yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",json!({"error":"Response exceeded the configured message safety limit."}))));
                                failed=true;break;
                            }
                            full.push_str(&token);
                            yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",json!({"t":token}))));
                        }
                    }
                }
                if failed{break;}
            }
        }
        if !failed && !full.is_empty(){if usage_in==0{usage_in=payload.get("messages").map(|v|count_tokens_rough(&v.to_string())).unwrap_or(0);}if usage_out==0{usage_out=count_tokens_rough(&full);}}
        let persisted=if !failed&&!full.is_empty(){persist_assistant(&st,&payload,full.clone(),usage_in,usage_out).await}else{false};
        let final_event=json!({"done":true,"in":usage_in,"out":usage_out,"persisted":persisted});
        yield Ok::<Bytes,std::io::Error>(Bytes::from(format!("data: {}\n\n",final_event)));
    };
    let mut response=Response::new(Body::from_stream(stream));*response.status_mut()=StatusCode::OK;
    response.headers_mut().insert(header::CONTENT_TYPE,HeaderValue::from_static("text/event-stream; charset=utf-8"));
    response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-cache, no-transform"));
    response.headers_mut().insert("x-accel-buffering",HeaderValue::from_static("no"));response
}

fn storage_size(root:&FsPath)->(u64,u64) {
    fn walk(path:&FsPath,bytes:&mut u64,files:&mut u64) {
        if let Ok(entries)=std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let child=entry.path();
                if let Ok(meta)=entry.metadata() {
                    if meta.is_file() { *bytes=bytes.saturating_add(meta.len()); *files=files.saturating_add(1); }
                    else if meta.is_dir() { walk(&child,bytes,files); }
                }
            }
        }
    }
    let (mut bytes,mut files)=(0,0); walk(root,&mut bytes,&mut files); (bytes,files)
}
async fn storage_stats(root:&FsPath)->(Value,u64) {
    let root=root.to_path_buf();
    let (used,files)=tokio::task::spawn_blocking(move||storage_size(&root)).await.unwrap_or((0,0));
    let limit=1024u64*1024*1024; let free=limit.saturating_sub(used);
    (json!({"usedBytes":used,"usedMB":(used as f64/1048576.0*100.0).round()/100.0,"limitMB":1024,"limitBytes":limit,"percent":(used as f64*100.0/limit as f64).min(100.0),"files":files,"freeBytes":free,"freeMB":free as f64/1048576.0,"mode":"server","provider":"Encrypted server storage","writable":true,"writeIssue":"","limitMode":"auto"}),used)
}

async fn upload_handler(State(state):State<AppState>,headers:HeaderMap,uri:Uri,mut multipart:Multipart)->Response {
    if !state.user_allowed(&headers).await{return need_login();}if !origin_ok(&headers,&uri){return err("Cross-site request blocked.",StatusCode::FORBIDDEN);}
    let mut fields=HashMap::<String,String>::new();let mut file_bytes:Option<Vec<u8>>=None;
    while let Ok(Some(field))=multipart.next_field().await {
        let name=field.name().unwrap_or("").to_string();
        if name=="file"{match field.bytes().await{Ok(b)=>file_bytes=Some(b.to_vec()),Err(_)=>return err("Could not read upload chunk.",StatusCode::BAD_REQUEST)}}
        else {let value=field.text().await.unwrap_or_default();fields.insert(name,value);}
    }
    let uid=fields.get("uid").map(String::as_str).unwrap_or("");if uid.len()!=24||!uid.chars().all(|c|c.is_ascii_hexdigit()){return err("Invalid upload request.",StatusCode::BAD_REQUEST);}
    let i=fields.get("i").and_then(|x|x.parse::<usize>().ok()).unwrap_or(usize::MAX);let n=fields.get("n").and_then(|x|x.parse::<usize>().ok()).unwrap_or(0);
    if n==0||n>40||i>=n{return err("Invalid upload chunk index.",StatusCode::BAD_REQUEST);}
    let Some(bytes)=file_bytes else{return err("Upload chunk is missing.",StatusCode::BAD_REQUEST);};if bytes.len()>1024*1024+64*1024{return err("Upload chunk is too large.",StatusCode::PAYLOAD_TOO_LARGE);}
    let chunk_dir=state.store.path(&format!("upload_chunks/{uid}"));if fs::create_dir_all(&chunk_dir).await.is_err(){return err("Could not create secure upload staging area.",StatusCode::INSUFFICIENT_STORAGE);}
    let sealed_chunk=match state.store.encrypt(&bytes){Ok(v)=>v,Err(_)=>return err("Could not encrypt upload chunk.",StatusCode::INTERNAL_SERVER_ERROR)};
    if fs::write(chunk_dir.join(format!("{i}.part")),&sealed_chunk).await.is_err(){return err("Could not save upload chunk.",StatusCode::INSUFFICIENT_STORAGE);}
    let mut total=0usize;let mut chunks=Vec::new();for index in 0..n{let p=chunk_dir.join(format!("{index}.part"));let raw=match fs::read(p).await{Ok(x)=>x,Err(_)=>return ok(json!({"ok":true,"done":false,"have":i+1}))};let part=match state.store.decrypt(&raw){Ok(x)=>x,Err(_)=>{let _=fs::remove_dir_all(&chunk_dir).await;return err("Upload staging data failed authentication.",StatusCode::BAD_REQUEST)}};total+=part.len();if total>MAX_UPLOAD_BYTES{let _=fs::remove_dir_all(&chunk_dir).await;return err("File too large (max 25 MB).",StatusCode::PAYLOAD_TOO_LARGE);}chunks.push(part);}
    let mut all=Vec::with_capacity(total);for c in chunks{all.extend_from_slice(&c);}let original=fields.get("name").map(String::as_str).unwrap_or("upload.bin");let ext=original.rsplit('.').next().unwrap_or("bin").to_ascii_lowercase();
    let (mime,kind)=match ext.as_str(){"png"=>("image/png","image"),"jpg"|"jpeg"=>("image/jpeg","image"),"gif"=>("image/gif","image"),"webp"=>("image/webp","image"),"avif"=>("image/avif","image"),"mp4"=>("video/mp4","video"),"webm"=>("video/webm","video"),"mov"=>("video/quicktime","video"),"pdf"=>("application/pdf","file"),"txt"=>("text/plain","file"),"md"=>("text/markdown","file"),"csv"=>("text/csv","file"),"json"=>("application/json","file"),"docx"=>("application/vnd.openxmlformats-officedocument.wordprocessingml.document","file"),"xlsx"=>("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet","file"),"pptx"=>("application/vnd.openxmlformats-officedocument.presentationml.presentation","file"),_=>{let _=fs::remove_dir_all(&chunk_dir).await;return err("This file type is not supported.",StatusCode::UNSUPPORTED_MEDIA_TYPE)}};
    if kind=="image"&&!image_magic_ok(ext.as_str(),&all){let _=fs::remove_dir_all(&chunk_dir).await;return err("That file is not a valid image.",StatusCode::UNSUPPORTED_MEDIA_TYPE);}
    let date=Local::now().format("%Y%m%d").to_string();let mut r=[0u8;9];OsRng.fill_bytes(&mut r);let suffix=r.iter().map(|x|format!("{x:02x}")).collect::<String>();let filename=format!("up_{date}_{suffix}.{ext}");
    let sealed=match state.store.encrypt(&all){Ok(v)=>v,Err(_)=>{let _=fs::remove_dir_all(&chunk_dir).await;return err("Could not encrypt uploaded file.",StatusCode::INTERNAL_SERVER_ERROR)}};
    if state.store.write_bytes(&format!("uploads/{filename}"),&sealed).await.is_err(){let _=fs::remove_dir_all(&chunk_dir).await;return err("Could not save uploaded file.",StatusCode::INSUFFICIENT_STORAGE);}
    let _=fs::remove_dir_all(&chunk_dir).await;
    let clean=original.chars().filter(|c|!c.is_control()).take(120).collect::<String>();
    ok(json!({"ok":true,"done":true,"file":filename,"name":clean,"mime":mime,"kind":kind,"bytes":total,"url":format!("/api?upload={filename}")}))
}
fn image_magic_ok(ext:&str,b:&[u8])->bool {match ext{"jpg"|"jpeg"=>b.starts_with(&[0xff,0xd8,0xff]),"png"=>b.starts_with(b"\x89PNG\r\n\x1a\n"),"gif"=>b.starts_with(b"GIF87a")||b.starts_with(b"GIF89a"),"webp"=>b.len()>12 && &b[..4]==b"RIFF" && &b[8..12]==b"WEBP","avif"=>b.len()>12 && &b[4..8]==b"ftyp",_=>false}}
#[derive(Deserialize)]struct MediaQuery{upload:Option<String>}
async fn media_get(State(state):State<AppState>,headers:HeaderMap,Query(q):Query<MediaQuery>)->Response {
    if !state.user_allowed(&headers).await{return (StatusCode::UNAUTHORIZED,"Login required").into_response();}
    let Some(name)=q.upload else{return (StatusCode::NOT_FOUND,"Not found").into_response();};
    if name.len()>100||!name.starts_with("up_")||name.contains('/')||name.contains('\\'){return StatusCode::NOT_FOUND.into_response();}
    match state.store.read_encrypted_bytes(&format!("uploads/{name}")).await {Ok(Some(bytes))=>{
        let ext=name.rsplit('.').next().unwrap_or("");let mime=match ext{"png"=>"image/png","jpg"|"jpeg"=>"image/jpeg","gif"=>"image/gif","webp"=>"image/webp","avif"=>"image/avif","mp4"=>"video/mp4","webm"=>"video/webm","mov"=>"video/quicktime","pdf"=>"application/pdf","txt"=>"text/plain; charset=utf-8","md"=>"text/markdown; charset=utf-8","csv"=>"text/csv; charset=utf-8","json"=>"application/json","docx"=>"application/vnd.openxmlformats-officedocument.wordprocessingml.document","xlsx"=>"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet","pptx"=>"application/vnd.openxmlformats-officedocument.presentationml.presentation",_=>"application/octet-stream"};
        let mut r=Response::new(Body::from(bytes));r.headers_mut().insert(header::CONTENT_TYPE,HeaderValue::from_static(mime));r.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("private, no-store"));r.headers_mut().insert("x-content-type-options",HeaderValue::from_static("nosniff"));r
    },_=>StatusCode::NOT_FOUND.into_response()}
}

fn client_builder()->Result<Client> { Ok(Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(12)).timeout(Duration::from_secs(180)).pool_idle_timeout(Duration::from_secs(90)).pool_max_idle_per_host(16).tcp_keepalive(Duration::from_secs(45)).build()?) }

#[tokio::main]
async fn main()->Result<()> {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_|"nex_ai_rust=info,tower_http=info".into())).init();
    let store=Store::new().await.context("initialize encrypted storage")?;
    let config=store.read::<AppConfig>("config.nxe").await?.unwrap_or_default();
    let state=AppState{store,config:Arc::new(RwLock::new(config)),sessions:Arc::new(RwLock::new(HashMap::new())),login_attempts:Arc::new(Mutex::new(HashMap::new())),chat_locks:Arc::new(Mutex::new(HashMap::new())),http:client_builder()?,started:Instant::now()};
    let app=Router::new()
        .route("/",get(index))
        .route("/admin",get(admin_page))
        .route("/admin/",get(admin_page))
        .route("/health",get(|State(state):State<AppState>|async move{Json(json!({"ok":true,"service":"nex-ai-rust","version":VERSION,"uptimeSeconds":state.started.elapsed().as_secs()}))}))
        .route("/api",post(main_api).get(media_get))
        .route("/upload",post(upload_handler))
        .nest_service("/static",ServeDir::new("static"))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY))
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state);
    let port=std::env::var("PORT").unwrap_or_else(|_|"10000".into());let addr:SocketAddr=format!("0.0.0.0:{port}").parse()?;
    let listener=TcpListener::bind(addr).await?;tracing::info!("NEX AI Rust {VERSION} listening on {addr}");axum::serve(listener,app).await?;Ok(())
}