use std::fs::{File, metadata};
use std::io::Read;
use std::time::Duration;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use reqwest::{Client, Url, multipart, redirect};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::super::nina_assistant::{DEEPSEEK_FLASH, OPENCODE_GO};
use super::super::p100::P100Error;
use super::{AnswerThinking, JSON, Operation, Setting, VERSION, WAV, contains_bytes, has_type};

pub(super) const MAX_PROMPT: usize = 64 * 1024;
const MAX_ANSWER: usize = 24 * 1024;
const MAX_TRANSCRIPT: usize = 12 * 1024;
pub(super) const MAX_TTS_INPUT: usize = 4 * 1024;
pub(super) const WAV_HEADER_BYTES: usize = 44;
pub(super) const MAX_STT_BYTES: usize = WAV_HEADER_BYTES + 16_000 * 60 * 2;
const MAX_TTS_BYTES: usize = WAV_HEADER_BYTES + 48_000 * 90 * 2;
const KEY_FILE_BYTES: u64 = 1024;
const MAX_JSON_BYTES: usize = 256 * 1024;
const HY4_FLASH: &str = "hy4-flash";

pub(super) struct Upstream {
    client: Client,
    endpoint: Url,
    model: String,
    voice: Option<String>,
    authorization: HeaderValue,
    secret: Zeroizing<String>,
    supports_no_thinking: bool,
}

pub(super) enum Input {
    Answer(String, AnswerThinking, Option<u32>),
    Stt(Vec<u8>),
    Tts(String),
}

impl Input {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Answer(text, _, _) | Self::Tts(text) => text.as_bytes(),
            Self::Stt(audio) => audio,
        }
    }
}

pub(super) enum Output {
    Text(String, Option<String>),
    Wav(Vec<u8>),
}

impl Output {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Text(text, _) => text.as_bytes(),
            Self::Wav(audio) => audio,
        }
    }
}

impl IntoResponse for Output {
    fn into_response(self) -> Response {
        match self {
            Self::Text(text, None) => {
                Json(json!({"version": VERSION, "text": text})).into_response()
            }
            Self::Text(text, Some(finish_reason)) => Json(json!({
                "version": VERSION,
                "text": text,
                "finish_reason": finish_reason,
            }))
            .into_response(),
            Self::Wav(bytes) => ([(header::CONTENT_TYPE, WAV)], bytes).into_response(),
        }
    }
}

impl Upstream {
    pub(super) fn from_setting(item: &Setting) -> Option<Self> {
        if !metadata(&item.key_file).ok()?.is_file() {
            return None;
        }
        let mut secret = Zeroizing::new(String::new());
        File::open(&item.key_file)
            .ok()?
            .take(KEY_FILE_BYTES + 1)
            .read_to_string(&mut secret)
            .ok()?;
        if secret.len() as u64 > KEY_FILE_BYTES {
            return None;
        }
        Self::build(item, secret.trim(), false)
    }

    pub(super) fn build(item: &Setting, key: &str, allow_http_fixture: bool) -> Option<Self> {
        let endpoint = Url::parse(&item.endpoint).ok()?;
        let supports_no_thinking = item.active_boosty
            && item.operation == Operation::Answers
            && endpoint.as_str() == OPENCODE_GO
            && matches!(
                (item.id.as_str(), item.model.as_str()),
                ("deepseek", DEEPSEEK_FLASH) | ("hy", HY4_FLASH)
            );
        let suffix = match item.operation {
            Operation::Answers => "/chat/completions",
            Operation::Stt => "/audio/transcriptions",
            Operation::Tts => "/audio/speech",
        };
        let loopback_fixture = cfg!(test)
            && allow_http_fixture
            && endpoint.scheme() == "http"
            && matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]"));
        if (endpoint.scheme() != "https" && !loopback_fixture)
            || endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !endpoint.path().ends_with(suffix)
            || !plain_field(&item.model)
            || match (item.operation, &item.voice) {
                (Operation::Tts, Some(voice)) => !plain_field(voice),
                (Operation::Answers | Operation::Stt, None) => false,
                _ => true,
            }
            || !(8..=512).contains(&key.len())
            || !key.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        let bearer = Zeroizing::new(format!("Bearer {key}"));
        let mut authorization = HeaderValue::from_str(&bearer).ok()?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .https_only(!loopback_fixture)
            .no_proxy()
            .referer(false)
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(24))
            .build()
            .ok()?;
        Some(Self {
            client,
            endpoint,
            model: item.model.clone(),
            voice: item.voice.clone(),
            authorization,
            secret: Zeroizing::new(key.to_owned()),
            supports_no_thinking,
        })
    }

    pub(super) fn contains_key(&self, body: &[u8]) -> bool {
        contains_bytes(body, self.secret.as_bytes())
    }

    fn request(&self) -> reqwest::RequestBuilder {
        self.client
            .post(self.endpoint.clone())
            .header(header::AUTHORIZATION, self.authorization.clone())
    }

    #[cfg(test)]
    pub(super) fn answer_request(
        &self,
        prompt: &str,
        thinking: AnswerThinking,
    ) -> Result<reqwest::RequestBuilder, P100Error> {
        self.answer_request_with_limit(prompt, thinking, None)
    }

    pub(super) fn answer_request_with_limit(
        &self,
        prompt: &str,
        thinking: AnswerThinking,
        max_tokens: Option<u32>,
    ) -> Result<reqwest::RequestBuilder, P100Error> {
        if thinking == AnswerThinking::Disabled && !self.supports_no_thinking {
            return Err(P100Error::Unavailable);
        }
        let max_tokens = max_tokens.unwrap_or(super::MAX_ANSWER_TOKENS);
        let mut payload = json!({"model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens, "stream": false});
        let mut request = self
            .request()
            .header(header::ACCEPT, JSON)
            .header(header::CONTENT_TYPE, JSON);
        if thinking == AnswerThinking::Disabled {
            request = request
                .header(header::USER_AGENT, "Suflyor-Subscription/1.0")
                .header("x-opencode-session", vpnctl_crypto::gen_uuid());
            payload["thinking"] = json!({"type": "disabled"});
        }
        Ok(request.body(payload.to_string()))
    }

    #[cfg(test)]
    pub(super) fn decode_answer(
        &self,
        body: &[u8],
        thinking: AnswerThinking,
    ) -> Result<Output, P100Error> {
        self.decode_answer_with_reason(body, thinking, false)
    }

    pub(super) fn decode_answer_with_reason(
        &self,
        body: &[u8],
        thinking: AnswerThinking,
        include_finish_reason: bool,
    ) -> Result<Output, P100Error> {
        let (content, finish_reason) = if thinking == AnswerThinking::Disabled {
            let decoded = VerifiedCompletion::parse(body)?;
            let [choice] = decoded.choices;
            let message = choice.message;
            if decoded.model != self.model
                || decoded.usage.completion_tokens_details.reasoning_tokens != 0
                || !message.reasoning_content.unwrap_or_default().is_empty()
                || !message.reasoning.unwrap_or_default().is_empty()
                || !message.reasoning_text.unwrap_or_default().is_empty()
                || !message.reasoning_details.unwrap_or_default().is_empty()
            {
                return Err(P100Error::Upstream);
            }
            (message.content, choice.finish_reason)
        } else {
            let decoded: Completion =
                serde_json::from_slice(body).map_err(|_| P100Error::Upstream)?;
            let mut choices = decoded.choices.into_iter();
            let choice = choices.next().ok_or(P100Error::Upstream)?;
            if choices.next().is_some() {
                return Err(P100Error::Upstream);
            }
            (choice.message.content, choice.finish_reason)
        };
        if !valid_text(&content, MAX_ANSWER) {
            return Err(P100Error::Upstream);
        }
        let finish_reason = if include_finish_reason {
            finish_reason.and_then(normalize_finish_reason)
        } else {
            None
        };
        Ok(Output::Text(content, finish_reason))
    }

    pub(super) async fn complete(&self, input: Input) -> Result<Output, P100Error> {
        let (thinking, include_finish_reason) = match &input {
            Input::Answer(_, thinking, max_tokens) => (*thinking, max_tokens.is_some()),
            _ => (AnswerThinking::Default, false),
        };
        let (operation, request) = match input {
            Input::Answer(prompt, thinking, max_tokens) => (
                Operation::Answers,
                self.answer_request_with_limit(&prompt, thinking, max_tokens)?,
            ),
            Input::Stt(bytes) => {
                let audio = multipart::Part::bytes(bytes).file_name("audio.wav")
                    .mime_str(WAV).map_err(|_| P100Error::Upstream)?;
                let body = multipart::Form::new().part("file", audio)
                    .text("model", self.model.clone()).text("response_format", "json");
                (Operation::Stt, self.request().header(header::ACCEPT, JSON).multipart(body))
            }
            Input::Tts(text) => (Operation::Tts, self.request()
                .header(header::ACCEPT, WAV).header(header::CONTENT_TYPE, JSON)
                .body(json!({"model": self.model, "voice": self.voice.as_deref().ok_or(P100Error::Unavailable)?,
                    "input": text, "response_format": "wav"}).to_string())),
        };
        let (media, limit) = match operation {
            Operation::Answers | Operation::Stt => (JSON, MAX_JSON_BYTES),
            Operation::Tts => (WAV, MAX_TTS_BYTES),
        };
        let response = request
            .send()
            .await
            .map_err(|error| request_error(&error))?;
        let body = read_bounded(response, media, limit).await?;
        match operation {
            Operation::Answers => {
                self.decode_answer_with_reason(&body, thinking, include_finish_reason)
            }
            Operation::Stt => {
                let decoded: Transcription =
                    serde_json::from_slice(&body).map_err(|_| P100Error::Upstream)?;
                if !valid_text(&decoded.text, MAX_TRANSCRIPT) {
                    return Err(P100Error::Upstream);
                }
                Ok(Output::Text(decoded.text, None))
            }
            Operation::Tts => {
                if !valid_wav(&body, 8_000, 48_000, 90) {
                    return Err(P100Error::Upstream);
                }
                Ok(Output::Wav(body))
            }
        }
    }
}

fn plain_field(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn request_error(error: &reqwest::Error) -> P100Error {
    if error.is_timeout() {
        P100Error::Timeout
    } else {
        P100Error::Upstream
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    media: &str,
    limit: usize,
) -> Result<Vec<u8>, P100Error> {
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(P100Error::Quota(Some(30)));
    }
    if response.status() != StatusCode::OK
        || !has_type(response.headers(), media)
        || response
            .content_length()
            .is_some_and(|bytes| bytes > limit as u64)
    {
        return Err(P100Error::Upstream);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| request_error(&error))?
    {
        if chunk.len() > limit - body.len() {
            return Err(P100Error::Upstream);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    content: String,
}

#[derive(Deserialize)]
struct VerifiedCompletion {
    choices: [VerifiedChoice; 1],
    model: String,
    usage: Usage,
}

impl VerifiedCompletion {
    fn parse(body: &[u8]) -> Result<Self, P100Error> {
        let shape: Value = serde_json::from_slice(body).map_err(|_| P100Error::Upstream)?;
        if ![
            "",
            "/choices/0",
            "/choices/0/message",
            "/usage",
            "/usage/completion_tokens_details",
        ]
        .iter()
        .all(|path| shape.pointer(path).is_some_and(Value::is_object))
        {
            return Err(P100Error::Upstream);
        }
        serde_json::from_slice(body).map_err(|_| P100Error::Upstream)
    }
}

#[derive(Deserialize)]
struct VerifiedChoice {
    message: VerifiedMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

fn normalize_finish_reason(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Deserialize)]
struct VerifiedMessage {
    content: String,
    reasoning_content: Option<String>,
    reasoning: Option<String>,
    reasoning_text: Option<String>,
    reasoning_details: Option<Vec<Value>>,
}

#[derive(Deserialize)]
struct Usage {
    completion_tokens_details: CompletionDetails,
}

#[derive(Deserialize)]
struct CompletionDetails {
    reasoning_tokens: u64,
}

#[derive(Deserialize)]
struct Transcription {
    text: String,
}

pub(super) fn valid_text(text: &str, limit: usize) -> bool {
    text.len() <= limit
        && !text.trim().is_empty()
        && !text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
}

pub(super) fn valid_wav(body: &[u8], min_rate: u32, max_rate: u32, max_seconds: u32) -> bool {
    let Some(data_bytes) = body
        .len()
        .checked_sub(WAV_HEADER_BYTES)
        .and_then(|len| u32::try_from(len).ok())
    else {
        return false;
    };
    let Ok(rate_bytes) = body[24..28].try_into() else {
        return false;
    };
    let rate = u32::from_le_bytes(rate_bytes);
    (min_rate..=max_rate).contains(&rate)
        && data_bytes > 0
        && data_bytes.is_multiple_of(2)
        && data_bytes / 2 <= rate * max_seconds
        && body[..WAV_HEADER_BYTES] == wav_header(rate, data_bytes)
}

pub(super) fn wav_header(rate: u32, data_bytes: u32) -> [u8; WAV_HEADER_BYTES] {
    let mut header = [0; WAV_HEADER_BYTES];
    header[..4].copy_from_slice(b"RIFF");
    header[4..8].copy_from_slice(&(36 + data_bytes).to_le_bytes());
    header[8..16].copy_from_slice(b"WAVEfmt ");
    header[16..20].copy_from_slice(&16u32.to_le_bytes());
    header[20..24].copy_from_slice(&[1, 0, 1, 0]);
    header[24..28].copy_from_slice(&rate.to_le_bytes());
    header[28..32].copy_from_slice(&(rate * 2).to_le_bytes());
    header[32..36].copy_from_slice(&[2, 0, 16, 0]);
    header[36..40].copy_from_slice(b"data");
    header[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    header
}
