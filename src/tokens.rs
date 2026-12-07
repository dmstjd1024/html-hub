use crate::{
    AppState,
    auth::{current_user, escape, page, shell},
    docs::{check_file, read_form},
};
use anyhow::Result;
use axum::{
    Json,
    extract::{Multipart, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::PrivateCookieJar;
use openidconnect::CsrfToken;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// 직원 한 명당 활성 토큰 하나. 서버에는 해시만 저장하므로 DB 가 새어도 토큰은 알 수 없다.
#[derive(Clone)]
pub struct Tokens(Arc<Mutex<Connection>>);

pub struct TokenInfo {
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// 직원 토큰 기한 (1년). 새어 나간 토큰이 끝없이 쓰이지 않게 한다 (정책서 T5).
const API_TTL: i64 = 365 * 24 * 3600;

/// OAuth 토큰 기한 (90일). 지나면 Claude 쪽에서 다시 연결한다. 토큰 응답의 expires_in 도 이 값을 쓴다.
pub const OAUTH_TTL: i64 = 90 * 24 * 3600;

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

impl Tokens {
    pub fn open(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS api_tokens (
                hash TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS oauth_tokens (
                hash TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                client TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER
            )",
        )?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    /// 새 토큰을 만들어 한 번만 돌려준다. 그 사람의 이전 토큰은 폐기된다.
    pub fn issue(&self, email: &str) -> Result<String> {
        // 128비트 난수 둘 = 256비트. 이 정도면 빠른 해시(SHA-256)로 충분하다.
        let token = format!(
            "hh_{}{}",
            CsrfToken::new_random().secret(),
            CsrfToken::new_random().secret()
        );
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE api_tokens SET revoked_at = ?2 WHERE email = ?1 AND revoked_at IS NULL",
            params![email, now_unix()],
        )?;
        tx.execute(
            "INSERT INTO api_tokens (hash, email, created_at) VALUES (?1, ?2, ?3)",
            params![hash(&token), email, now_unix()],
        )?;
        tx.commit()?;
        Ok(token)
    }

    pub fn revoke(&self, email: &str) -> Result<()> {
        self.0.lock().unwrap().execute(
            "UPDATE api_tokens SET revoked_at = ?2 WHERE email = ?1 AND revoked_at IS NULL",
            params![email, now_unix()],
        )?;
        Ok(())
    }

    /// 폐기되지 않은 토큰의 주인 이메일. 쓴 시각을 남긴다.
    pub fn owner(&self, token: &str) -> Result<Option<String>> {
        let conn = self.0.lock().unwrap();
        let h = hash(token);
        let email: Option<String> = conn
            .query_row(
                "SELECT email FROM api_tokens WHERE hash = ?1 AND revoked_at IS NULL AND created_at > ?2",
                params![h, now_unix() - API_TTL],
                |r| r.get(0),
            )
            .optional()?;
        if email.is_some() {
            conn.execute("UPDATE api_tokens SET last_used_at = ?2 WHERE hash = ?1", params![h, now_unix()])?;
            return Ok(email);
        }
        // OAuth 로 연결한 도구(Claude 커넥터 등)의 토큰. 기한이 지나면 다시 연결해야 한다.
        let email: Option<String> = conn
            .query_row(
                "SELECT email FROM oauth_tokens WHERE hash = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                params![h, now_unix()],
                |r| r.get(0),
            )
            .optional()?;
        if email.is_some() {
            conn.execute("UPDATE oauth_tokens SET last_used_at = ?2 WHERE hash = ?1", params![h, now_unix()])?;
        }
        Ok(email)
    }

    /// OAuth 로 연결한 도구에 줄 토큰. 직원 토큰(hh_)과 따로 두어 서로를 폐기하지 않는다.
    pub fn issue_oauth(&self, email: &str, client: &str) -> Result<String> {
        let token = format!("hho_{}{}", CsrfToken::new_random().secret(), CsrfToken::new_random().secret());
        let now = now_unix();
        self.0.lock().unwrap().execute(
            "INSERT INTO oauth_tokens (hash, email, client, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash(&token), email, client, now, now + OAUTH_TTL],
        )?;
        Ok(token)
    }

    /// 그 사람이 OAuth 로 연결한, 아직 살아 있는 도구들 (최근 연결순).
    pub fn connections(&self, email: &str) -> Result<Vec<(i64, String, TokenInfo)>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT client, created_at, last_used_at, rowid FROM oauth_tokens \
             WHERE email = ?1 AND revoked_at IS NULL AND expires_at > ?2 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![email, now_unix()], |r| {
            Ok((r.get(3)?, r.get(0)?, TokenInfo { created_at: r.get(1)?, last_used_at: r.get(2)? }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// 내 연결 하나만 끊는다. 남의 번호를 보내도 이메일이 달라 아무것도 바뀌지 않는다.
    pub fn revoke_connection(&self, email: &str, id: i64) -> Result<()> {
        self.0.lock().unwrap().execute(
            "UPDATE oauth_tokens SET revoked_at = ?3 WHERE rowid = ?2 AND email = ?1 AND revoked_at IS NULL",
            params![email, id, now_unix()],
        )?;
        Ok(())
    }

    /// 살아 있는 OAuth 연결 전부 (이메일, 클라이언트). 관리자 화면용.
    pub fn all_connections(&self) -> Result<Vec<(String, String)>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT email, client FROM oauth_tokens WHERE revoked_at IS NULL AND expires_at > ?1")?;
        let rows = stmt.query_map([now_unix()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn revoke_oauth(&self, email: &str) -> Result<()> {
        self.0.lock().unwrap().execute(
            "UPDATE oauth_tokens SET revoked_at = ?2 WHERE email = ?1 AND revoked_at IS NULL",
            params![email, now_unix()],
        )?;
        Ok(())
    }

    pub fn info(&self, email: &str) -> Result<Option<TokenInfo>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT created_at, last_used_at FROM api_tokens WHERE email = ?1 AND revoked_at IS NULL AND created_at > ?2",
                params![email, now_unix() - API_TTL],
                |r| Ok(TokenInfo { created_at: r.get(0)?, last_used_at: r.get(1)? }),
            )
            .optional()?)
    }

    /// 폐기되지 않은 토큰 전부를 최근 발급순으로 (관리자 화면용, 정책서 T5 의 위험 대응).
    pub fn active(&self) -> Result<Vec<(String, TokenInfo)>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT email, created_at, last_used_at FROM api_tokens WHERE revoked_at IS NULL AND created_at > ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([now_unix() - API_TTL], |r| Ok((r.get(0)?, TokenInfo { created_at: r.get(1)?, last_used_at: r.get(2)? })))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn show_time(unix: i64) -> String {
    crate::docs::when(unix)
}

/// 복사 버튼이 붙은 한 줄. 누르는 동작은 shell 의 스크립트가 맡는다.
fn cmd(text: &str) -> String {
    format!("<div class=\"cmd\"><code>{text}</code><button type=\"button\" class=\"btn line sm\" data-copy>복사</button></div>")
}

fn day(unix: i64) -> String {
    crate::docs::show_time(unix).split(' ').next().unwrap_or_default().to_owned()
}

/// "AI 연결" 화면: 도구를 골라 연결하고, 연결된 도구를 보고 끊는다. 액세스 키(직원 토큰)는 고급으로 접어 둔다.
pub async fn tokens_page(State(app): State<AppState>, jar: PrivateCookieJar) -> Response {
    let user = match current_user(&app, &jar) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (info, connected) = match app.tokens.info(&user.email).and_then(|i| Ok((i, app.tokens.connections(&user.email)?))) {
        Ok(v) => v,
        Err(e) => {
            log!("연결 조회 실패: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let url = format!("{}/mcp", escape(app.base_url.trim_end_matches('/')));

    let allow = "<li>브라우저가 열리면 회사 계정으로 로그인하고, 확인란을 체크한 뒤 <b>허용</b>을 누릅니다.</li>";
    let tool = |open: bool, name: &str, hint: &str, steps: String| {
        let open = if open { " open" } else { "" };
        format!("<details class=\"tool\" name=\"tool\"{open}><summary><b>{name}</b><span>{hint}</span></summary><ol>{steps}</ol></details>")
    };
    let tools = [
        tool(
            true,
            "claude.ai · Claude 앱",
            "웹, 데스크톱, 휴대폰. 설치할 것이 없어 가장 쉽습니다",
            format!(
                "<li>Claude 의 <b>설정 → 커넥터 → 사용자 지정 커넥터 추가</b>를 엽니다.</li>\
                 <li>이름은 <b>survey</b>, 주소는 아래를 붙여 넣고 <b>연결</b>을 누릅니다.{}</li>{allow}\
                 <li class=\"quiet\">회사 요금제라면 조직 관리자가 커넥터를 먼저 추가해야 할 수 있습니다.</li>",
                cmd(&url)
            ),
        ),
        tool(
            false,
            "Claude Code",
            "터미널에서 쓰는 Claude",
            format!(
                "<li>터미널에서 한 번 실행합니다.{}</li><li>Claude Code 안에서 <b>/mcp</b> 를 입력하고 survey 의 <b>Authenticate</b> 를 고릅니다.</li>{allow}",
                cmd(&format!("claude mcp add --transport http survey {url}"))
            ),
        ),
        tool(
            false,
            "Codex",
            "OpenAI 의 코딩 도구",
            format!(
                "<li>터미널에서 실행합니다.{}</li>{allow}<li class=\"quiet\">다시 로그인할 때는 <code>codex mcp login survey</code></li>",
                cmd(&format!("codex mcp add survey --url {url}"))
            ),
        ),
    ]
    .concat();

    let rows: String = connected
        .iter()
        .map(|(id, client, i)| {
            format!(
                "<li><div><b>{name}</b><small>연결 {} · 마지막 사용 {} · {} 만료</small></div>\
                 <form method=\"post\" action=\"/tokens/connections/revoke\" \
                 onsubmit=\"return confirm('이 연결을 끊을까요? 그 도구는 다시 연결해야 올릴 수 있습니다.')\">\
                 <input type=\"hidden\" name=\"id\" value=\"{id}\"><button class=\"link danger\">연결 끊기</button></form></li>",
                day(i.created_at),
                i.last_used_at.map_or("없음".into(), show_time),
                day(i.created_at + OAUTH_TTL),
                name = escape(client),
            )
        })
        .collect();
    let list = if connected.is_empty() {
        "<p class=\"quiet\">아직 연결한 도구가 없습니다. 위에서 도구를 골라 연결하면 여기에 나타납니다.</p>".to_owned()
    } else {
        let all = if connected.len() < 2 {
            ""
        } else {
            "<form method=\"post\" action=\"/tokens/connections/revoke\" style=\"margin-top:10px\" \
             onsubmit=\"return confirm('연결을 모두 끊을까요? 다시 쓰려면 도구마다 다시 연결해야 합니다.')\">\
             <button class=\"link danger\">모두 끊기</button></form>"
        };
        format!("<ul class=\"conns\">{rows}</ul>{all}")
    };

    let says: String = [
        "이번 분기 실적을 차트 있는 보고서로 만들어서 survey 에 올려줘",
        "방금 올린 문서에 표를 추가해서 같은 링크로 고쳐줘",
        "워크숍 만족도 조사해줘",
        "회식 날짜 투표 받아줘",
    ]
    .iter()
    .map(|t| cmd(t))
    .collect();
    let says = format!("{says}<p class=\"quiet\">\"조사해줘\", \"설문\", \"투표\" 라고 하면 설문을 만듭니다. 올리기 전에 질문을 보여 주고 확인받습니다.</p>");

    // 쓰고 있는 키가 있으면 새로 발급하기 전에 묻는다 (이전 키가 바로 폐기된다).
    let key = match &info {
        Some(i) => format!(
            "<p><b>발급된 액세스 키가 있습니다.</b><br><span class=\"quiet\">발급 {} · 마지막 사용 {} · {} 만료</span></p>\
             <div class=\"key-actions\"><form method=\"post\" action=\"/tokens\" \
             onsubmit=\"return confirm('다시 발급하면 지금 키는 바로 폐기되어, 그 키를 쓰는 곳은 더 올리지 못합니다. 계속할까요?')\">\
             <button class=\"btn line\">다시 발급</button></form>\
             <form method=\"post\" action=\"/tokens/revoke\" \
             onsubmit=\"return confirm('액세스 키를 폐기할까요? 이 키를 쓰는 곳은 더 올리지 못합니다.')\">\
             <button class=\"link danger\">폐기</button></form></div>",
            day(i.created_at),
            i.last_used_at.map_or("없음".into(), show_time),
            day(i.created_at + API_TTL),
        ),
        None => "<form method=\"post\" action=\"/tokens\"><button class=\"btn line\">액세스 키 발급</button></form>".to_owned(),
    };
    let key_open = if info.is_some() { " open" } else { "" };

    shell(
        &app,
        &user,
        "/tokens",
        &format!(
            "<div class=\"head\"><div><h1>AI 연결</h1>\
             <p class=\"lede\">Claude 나 Codex 를 연결하면 \"survey 에 올려줘\", \"만족도 조사해줘\" 한마디로 문서와 설문이 올라갑니다. \
             연결한 도구가 올리거나 고친 문서는 {} 님 이름으로 기록됩니다.</p></div></div>\
             <div class=\"connect\"><section><h2>1. 쓰는 도구를 골라 연결하세요</h2>{tools}</section>\
             <section><h2>2. 연결한 뒤 이렇게 말해 보세요</h2>{says}</section>\
             <section class=\"panel\"><h2>연결된 도구</h2>{list}</section>\
             <details class=\"adv\"{key_open}><summary>액세스 키 (고급)</summary>\
             <p class=\"quiet\">스크립트나 자동화처럼 브라우저 로그인을 할 수 없는 곳에서만 씁니다. 위 방법으로 연결했다면 필요 없습니다. \
             키는 비밀번호와 같으니 남에게 알려 주지 마세요. 발급하고 1년이 지나면 만료됩니다.</p>{key}</details></div>",
            escape(&user.name)
        ),
    )
    .into_response()
}

pub async fn tokens_issue(State(app): State<AppState>, jar: PrivateCookieJar) -> Response {
    let user = match current_user(&app, &jar) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match app.tokens.issue(&user.email) {
        Ok(token) => {
            let base = escape(app.base_url.trim_end_matches('/'));
            shell(
                &app,
                &user,
                "/tokens",
                &format!(
                    "<div class=\"head\"><div><h1>새 액세스 키</h1>\
                     <p class=\"lede\">이 화면을 벗어나면 다시 볼 수 없습니다. 지금 복사해 안전한 곳에 두세요.</p></div></div>\
                     <div class=\"connect\"><section>{}</section>\
                     <section><h2>터미널에서 파일 올리기</h2>{}</section>\
                     <section><h2>로그인 화면 없이 Claude Code 에 붙이기</h2>{}</section>\
                     <p><a href=\"/tokens\">AI 연결로 돌아가기</a></p></div>",
                    cmd(&token),
                    cmd(&format!(
                        "curl -H \"Authorization: Bearer {token}\" -F title=\"제목\" -F project=\"프로젝트\" -F file=@문서.html {base}/api/upload"
                    )),
                    cmd(&format!(
                        "claude mcp add --transport http survey {base}/mcp --header \"Authorization: Bearer {token}\""
                    )),
                ),
            )
            .into_response()
        }
        Err(e) => {
            log!("토큰 발급 실패: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn tokens_revoke(State(app): State<AppState>, jar: PrivateCookieJar) -> Response {
    let user = match current_user(&app, &jar) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match app.tokens.revoke(&user.email) {
        Ok(()) => Redirect::to("/tokens").into_response(),
        Err(e) => {
            log!("토큰 폐기 실패: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(serde::Deserialize)]
pub struct ConnectionForm {
    id: Option<i64>,
}

/// `id` 가 있으면 그 연결 하나, 없으면 내 연결 모두를 끊는다.
pub async fn connections_revoke(
    State(app): State<AppState>,
    jar: PrivateCookieJar,
    axum::Form(form): axum::Form<ConnectionForm>,
) -> Response {
    let user = match current_user(&app, &jar) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let done = match form.id {
        Some(id) => app.tokens.revoke_connection(&user.email, id),
        None => app.tokens.revoke_oauth(&user.email),
    };
    match done {
        Ok(()) => {
            log!("Claude·Codex 연결 끊음: {} ({})", user.email, form.id.map_or("모두".into(), |i| format!("#{i}")));
            Redirect::to("/tokens").into_response()
        }
        Err(e) => {
            log!("연결 끊기 실패: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub(crate) fn admin_only() -> Response {
    (StatusCode::FORBIDDEN, page("관리자만 할 수 있습니다. <a href=\"/\">목록으로</a>")).into_response()
}

/// 직원들의 활성 토큰 목록과 강제 폐기 (정책서 T5: 토큰이 새면 관리자가 막는다).
pub async fn admin_tokens(State(app): State<AppState>, jar: PrivateCookieJar) -> Response {
    let user = match current_user(&app, &jar) {
        Ok(u) if u.is_admin() => u,
        Ok(_) => return admin_only(),
        Err(r) => return r,
    };
    let (list, conns) = match app.tokens.active().and_then(|l| Ok((l, app.tokens.all_connections()?))) {
        Ok(v) => v,
        Err(e) => {
            log!("토큰 목록 조회 실패: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // 직원 토큰이 없어도 연결만 있는 사람이 있으니 이메일을 합쳐 한 줄씩 보인다.
    let mut emails: Vec<String> = list.iter().map(|(e, _)| e.clone()).chain(conns.iter().map(|(e, _)| e.clone())).collect();
    emails.sort();
    emails.dedup();
    let list: Vec<(String, Option<&TokenInfo>, usize)> = emails
        .into_iter()
        .map(|e| {
            let token = list.iter().find(|(x, _)| *x == e).map(|(_, i)| i);
            let n = conns.iter().filter(|(x, _)| *x == e).count();
            (e, token, n)
        })
        .collect();
    let rows: String = list
        .iter()
        .map(|(email, token, n)| {
            format!(
                "<tr><td>{email}</td><td class=\"when\">{}</td><td class=\"when\">{}</td><td class=\"num\">{n}</td><td class=\"actions\">\
                 <form method=\"post\" action=\"/admin/tokens/revoke\" onsubmit=\"return confirm('{email} 의 액세스 키와 Claude·Codex 연결을 모두 끊을까요?')\">\
                 <input type=\"hidden\" name=\"email\" value=\"{email}\"><button class=\"link danger\">모두 끊기</button></form></td></tr>",
                token.map_or("없음".into(), |i| show_time(i.created_at)),
                token.and_then(|i| i.last_used_at).map_or("없음".into(), show_time),
                email = escape(email),
            )
        })
        .collect();
    let body = if list.is_empty() {
        "<p class=\"empty\">발급된 키나 연결이 없습니다.</p>".to_owned()
    } else {
        format!(
            "<div class=\"table-wrap narrow\"><table><thead><tr><th>직원</th><th>액세스 키 발급</th><th>마지막 사용</th>\
             <th class=\"num\">Claude·Codex 연결</th><th><span class=\"visually-hidden\">할 일</span></th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    };
    shell(
        &app,
        &user,
        "/admin/tokens",
        &format!(
            "<div class=\"head\"><div><h1>연결 관리</h1>\
             <p class=\"lede\">키가 새었거나 기기를 잃었다면 여기서 끊으세요. 액세스 키와 Claude·Codex 연결이 함께 끊기고, 직원은 AI 연결 화면에서 다시 연결할 수 있습니다. 계정 자체를 막으려면 <a href=\"/admin/users\">구성원</a> 화면에서 끄세요.</p></div></div>{body}"
        ),
    )
    .into_response()
}

#[derive(serde::Deserialize)]
pub struct RevokeForm {
    email: String,
}

pub async fn admin_tokens_revoke(
    State(app): State<AppState>,
    jar: PrivateCookieJar,
    axum::Form(form): axum::Form<RevokeForm>,
) -> Response {
    let admin = match current_user(&app, &jar) {
        Ok(u) if u.is_admin() => u,
        Ok(_) => return admin_only(),
        Err(r) => return r,
    };
    // 직원 토큰과 Claude·Codex 연결(OAuth) 토큰을 함께 끊는다. 하나만 끊으면 새었을 때 다른 쪽으로 계속 올릴 수 있다.
    match app.tokens.revoke(&form.email).and_then(|()| app.tokens.revoke_oauth(&form.email)) {
        Ok(()) => {
            log!("관리자 토큰 폐기: {} 가 {} 의 직원 토큰과 연결을 모두 끊음", admin.email, form.email);
            Redirect::to("/admin/tokens").into_response()
        }
        Err(e) => {
            log!("토큰 폐기 실패: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn api_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// 토큰으로 올린다. 쿠키는 보지 않는다. 명단은 매번 다시 확인한다.
pub async fn api_upload(State(app): State<AppState>, headers: HeaderMap, form: Multipart) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "Authorization: Bearer 토큰이 필요합니다.");
    };
    let user = match app.tokens.owner(token).map(|e| e.map(|e| app.users.find_active(&e))) {
        Ok(Some(Ok(Some(u)))) => u,
        Ok(Some(Err(_))) | Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "서버 오류"),
        _ => return api_error(StatusCode::UNAUTHORIZED, "토큰이 올바르지 않거나 폐기되었거나 등록되지 않은 계정입니다."),
    };
    let form = match read_form(form).await {
        Ok(f) => f,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };
    if let Err(msg) = crate::docs::check_meta(&form.title, &form.project) {
        return api_error(StatusCode::BAD_REQUEST, msg);
    }
    let bytes = match check_file(form.file) {
        Ok(b) => b,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };
    match app.docs.with_quota(&user.email, || app.docs.insert(&form.title, &form.project, &user, &bytes)) {
        Ok(None) => api_error(StatusCode::TOO_MANY_REQUESTS, crate::docs::OVER_QUOTA),
        Ok(Some(id)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "id": id, "url": format!("{}/d/{id}", app.base_url.trim_end_matches('/')) })),
        )
            .into_response(),
        Err(e) => {
            log!("문서 저장 실패: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "서버 오류")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 토큰은_주인을_알려주고_재발급하면_이전_것이_폐기된다() {
        let t = Tokens::open(":memory:").unwrap();
        let first = t.issue("a@x.im").unwrap();
        assert!(first.starts_with("hh_") && first.len() == 3 + 22 + 22);
        assert_eq!(t.owner(&first).unwrap().as_deref(), Some("a@x.im"));
        assert!(t.info("a@x.im").unwrap().unwrap().last_used_at.is_some());
        assert_eq!(t.owner("hh_틀린값").unwrap(), None);
        let second = t.issue("a@x.im").unwrap();
        assert_eq!(t.owner(&first).unwrap(), None, "이전 토큰은 폐기");
        assert_eq!(t.owner(&second).unwrap().as_deref(), Some("a@x.im"));
        t.revoke("a@x.im").unwrap();
        assert_eq!(t.owner(&second).unwrap(), None);
        assert!(t.info("a@x.im").unwrap().is_none());
    }

    #[test]
    fn 직원_토큰은_1년이_지나면_못_쓴다() {
        let t = Tokens::open(":memory:").unwrap();
        let tok = t.issue("a@x.im").unwrap();
        t.0.lock().unwrap().execute("UPDATE api_tokens SET created_at = created_at - ?1", [API_TTL + 1]).unwrap();
        assert_eq!(t.owner(&tok).unwrap(), None);
        assert!(t.info("a@x.im").unwrap().is_none() && t.active().unwrap().is_empty());
    }

    #[test]
    fn 다른_사람의_토큰은_섞이지_않는다() {
        let t = Tokens::open(":memory:").unwrap();
        let (a, b) = (t.issue("a@x.im").unwrap(), t.issue("b@x.im").unwrap());
        assert_eq!(t.owner(&a).unwrap().as_deref(), Some("a@x.im"));
        assert_eq!(t.owner(&b).unwrap().as_deref(), Some("b@x.im"));
    }

    #[test]
    fn 활성_토큰만_최근_발급순으로_보이고_폐기하면_빠진다() {
        let t = Tokens::open(":memory:").unwrap();
        t.issue("a@x.im").unwrap();
        t.issue("a@x.im").unwrap();
        let b = t.issue("b@x.im").unwrap();
        t.0.lock().unwrap().execute("UPDATE api_tokens SET created_at = created_at + 10 WHERE email = 'b@x.im'", []).unwrap();
        let emails: Vec<String> = t.active().unwrap().into_iter().map(|(e, _)| e).collect();
        assert_eq!(emails, ["b@x.im", "a@x.im"], "재발급으로 폐기된 것은 빠진다");
        t.revoke("b@x.im").unwrap();
        assert_eq!(t.owner(&b).unwrap(), None);
        assert_eq!(t.active().unwrap().len(), 1);
    }

    #[test]
    fn 저장소에는_토큰_원문이_없다() {
        let t = Tokens::open(":memory:").unwrap();
        let token = t.issue("a@x.im").unwrap();
        let stored: String = t.0.lock().unwrap().query_row("SELECT hash FROM api_tokens", [], |r| r.get(0)).unwrap();
        assert!(!stored.contains(&token) && stored.len() == 64);
    }
}
