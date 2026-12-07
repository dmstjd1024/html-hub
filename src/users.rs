use crate::{
    AppState,
    auth::{current_user, escape, page, shell},
    tokens::admin_only,
};
use anyhow::Result;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::PrivateCookieJar;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Users(Arc<Mutex<Connection>>);

pub struct User {
    pub email: String,
    pub name: String,
    pub role: String,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

// 구글 로그인 앱이 공개라 누구나 요청을 남길 수 있다. 대기 목록이 끝없이 쌓이지 않게 막는다.
const MAX_PENDING: i64 = 100;

/// 활성 계정이 아닌 사람이 로그인했을 때의 상태.
#[derive(Debug, PartialEq)]
pub enum Access {
    /// 승인 대기 (role = 'pending', active = 0 이라 모든 접근이 막힌다)
    Pending,
    /// 꺼졌거나 거절된 계정
    Off,
    /// 대기가 가득 차 요청을 남기지 못했다
    Full,
}

// 구글 관리 콘솔 "사용자 다운로드" JSON 형식 그대로다.
#[derive(Deserialize)]
struct Export {
    users: Vec<ExportUser>,
}

#[derive(Deserialize)]
struct ExportUser {
    #[serde(rename = "First Name [Required]")]
    first: String,
    #[serde(rename = "Last Name [Required]")]
    last: String,
    #[serde(rename = "Email Address [Required]")]
    email: String,
    #[serde(rename = "Status [READ ONLY]")]
    status: String,
}

impl Users {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        // 같은 DB 를 docs·tokens 도 따로 연다. 쓰는 순간 바로 실패하지 않게 기다린다.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                department TEXT,
                role TEXT NOT NULL DEFAULT 'member',
                active INTEGER NOT NULL
            )",
        )?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    /// 내보내기 JSON 을 반영하고 반영한 사람 수를 돌려준다.
    /// 소속·역할은 건드리지 않고, 파일에 없는 사람은 그대로 둔다.
    pub fn import(&self, json: &str) -> Result<usize> {
        let export: Export = serde_json::from_str(json)?;
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare(
            "INSERT INTO users (email, name, active) VALUES (?1, ?2, ?3)
             ON CONFLICT(email) DO UPDATE SET name = excluded.name, active = excluded.active,
                 role = CASE role WHEN 'pending' THEN 'member' ELSE role END",
        )?;
        for u in &export.users {
            // 한국어 이름은 성+이름 순서로 붙인다.
            let name = format!("{}{}", u.last.trim(), u.first.trim());
            stmt.execute(params![
                u.email.trim().to_lowercase(),
                name,
                u.status == "Active"
            ])?;
        }
        Ok(export.users.len())
    }

    /// 내보내기 파일에 없는 활성 계정을 비활성화하고 그 이메일들을 돌려준다 (구글에서 지운 퇴사자는 파일에 안 나온다).
    /// 파일 밖에서 손으로 넣은 계정도 꺼지므로 `import-users --deactivate-missing` 으로만 부른다.
    pub fn deactivate_missing(&self, json: &str) -> Result<Vec<String>> {
        let export: Export = serde_json::from_str(json)?;
        let keep: Vec<String> = export.users.iter().map(|u| u.email.trim().to_lowercase()).collect();
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT email FROM users WHERE active = 1 ORDER BY email")?;
        let gone: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|e| !keep.contains(e))
            .collect();
        for e in &gone {
            conn.execute("UPDATE users SET active = 0 WHERE email = ?1", [e])?;
        }
        Ok(gone)
    }

    /// 한 사람의 역할을 바꾸거나(admin·member) 끈다(off). 없는 사람은 이름을 주면 새로 넣는다.
    pub fn set(&self, email: &str, role: &str, name: Option<&str>) -> Result<()> {
        let email = email.trim().to_lowercase();
        let conn = self.0.lock().unwrap();
        let changed = match role {
            // 대기 중인 사람을 끄면 거절이다. 다시 대기로 돌아가지 않게 일원으로 바꿔 둔다.
            "off" => conn.execute(
                "UPDATE users SET active = 0, role = CASE role WHEN 'pending' THEN 'member' ELSE role END WHERE email = ?1",
                [&email],
            )?,
            "admin" | "member" => match name {
                Some(n) => conn.execute(
                    "INSERT INTO users (email, name, role, active) VALUES (?1, ?2, ?3, 1)
                     ON CONFLICT(email) DO UPDATE SET name = excluded.name, role = excluded.role, active = 1",
                    params![email, n, role],
                )?,
                None => conn.execute("UPDATE users SET role = ?2, active = 1 WHERE email = ?1", params![email, role])?,
            },
            _ => anyhow::bail!("역할은 admin, member, off 중 하나다"),
        };
        anyhow::ensure!(changed == 1, "{email} 이 명단에 없다. 새로 넣으려면 이름을 함께 준다");
        Ok(())
    }

    /// 활성이 아닌 계정의 로그인. 처음 보는 계정이면 승인 대기로 넣는다.
    pub fn request(&self, email: &str, name: &str) -> Result<Access> {
        let email = email.trim().to_lowercase();
        let conn = self.0.lock().unwrap();
        let role: Option<String> = conn
            .query_row("SELECT role FROM users WHERE email = ?1", [&email], |r| r.get(0))
            .optional()?;
        if let Some(role) = role {
            return Ok(if role == "pending" { Access::Pending } else { Access::Off });
        }
        let waiting: i64 = conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'pending'", [], |r| r.get(0))?;
        if waiting >= MAX_PENDING {
            return Ok(Access::Full);
        }
        conn.execute(
            "INSERT INTO users (email, name, role, active) VALUES (?1, ?2, 'pending', 0)",
            params![email, name],
        )?;
        Ok(Access::Pending)
    }

    /// 대기 중인 사람을 일원으로 올린다. 대기가 아니었으면 false.
    pub fn approve(&self, email: &str) -> Result<bool> {
        let conn = self.0.lock().unwrap();
        Ok(conn.execute(
            "UPDATE users SET role = 'member', active = 1 WHERE email = ?1 AND role = 'pending'",
            [email.trim().to_lowercase()],
        )? == 1)
    }

    pub fn pending_count(&self) -> Result<i64> {
        let conn = self.0.lock().unwrap();
        Ok(conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'pending'", [], |r| r.get(0))?)
    }

    /// 새 사람만 넣는다. 이미 있으면 false 이고 아무것도 바꾸지 않는다.
    pub fn add(&self, email: &str, name: &str, role: &str) -> Result<bool> {
        let conn = self.0.lock().unwrap();
        Ok(conn.execute(
            "INSERT INTO users (email, name, role, active) VALUES (?1, ?2, ?3, 1) ON CONFLICT(email) DO NOTHING",
            params![email, name, role],
        )? == 1)
    }

    /// 꺼진 사람까지 모두. 승인 대기, 사용 중, 관리자, 이름 순이다.
    pub fn list(&self) -> Result<Vec<(User, bool)>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT email, name, role, active FROM users ORDER BY role = 'pending' DESC, active DESC, role, name, email")?;
        let rows = stmt.query_map([], |r| {
            Ok((User { email: r.get(0)?, name: r.get(1)?, role: r.get(2)? }, r.get(3)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// 등록되어 있고 활성인 사람만 돌려준다.
    pub fn find_active(&self, email: &str) -> Result<Option<User>> {
        let conn = self.0.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT email, name, role FROM users WHERE email = ?1 AND active = 1",
                [email.trim().to_lowercase()],
                |row| {
                    Ok(User {
                        email: row.get(0)?,
                        name: row.get(1)?,
                        role: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }
}

fn role_options(current: &str) -> String {
    [("member", "일원"), ("admin", "관리자")]
        .iter()
        .map(|(v, label)| {
            let sel = if *v == current { " selected" } else { "" };
            format!("<option value=\"{v}\"{sel}>{label}</option>")
        })
        .collect()
}

pub async fn admin_users(State(app): State<AppState>, jar: PrivateCookieJar) -> Response {
    let me = match current_user(&app, &jar) {
        Ok(u) if u.is_admin() => u,
        Ok(_) => return admin_only(),
        Err(r) => return r,
    };
    let list = match app.users.list() {
        Ok(l) => l,
        Err(e) => {
            log!("구성원 목록 조회 실패: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let rows: String = list
        .iter()
        .map(|(u, active)| {
            let (name, email) = (escape(&u.name), escape(&u.email));
            let hidden = format!("<input type=\"hidden\" name=\"email\" value=\"{email}\">");
            let pending = u.role == "pending";
            let (role, action) = if pending {
                let button = |role: &str, label: &str, class: &str| {
                    format!(
                        "<form method=\"post\" action=\"/admin/users\">{hidden}<input type=\"hidden\" name=\"role\" value=\"{role}\">\
                         <button class=\"{class}\">{label}</button></form>"
                    )
                };
                ("—".to_owned(), button("approve", "승인", "btn sm") + &button("off", "거절", "link danger"))
            } else if u.email == me.email {
                ("관리자".to_owned(), "<span class=\"quiet\">본인</span>".to_owned())
            } else if *active {
                (
                    format!(
                        "<form method=\"post\" action=\"/admin/users\">{hidden}<select name=\"role\" aria-label=\"{email} 역할\">{}</select> \
                         <button class=\"link\">바꾸기</button></form>",
                        role_options(&u.role)
                    ),
                    // 메일을 confirm 문구(JS 문자열)에 넣지 않는다. CLI 로는 ' 가 든 메일도 들어올 수 있다.
                    format!(
                        "<form method=\"post\" action=\"/admin/users\" onsubmit=\"return confirm('이 계정을 끌까요? 로그인과 AI 연결이 바로 막힙니다.')\">{hidden}\
                         <input type=\"hidden\" name=\"role\" value=\"off\"><button class=\"link danger\">끄기</button></form>"
                    ),
                )
            } else {
                let kept = if u.is_admin() { "admin" } else { "member" };
                (
                    if u.is_admin() { "관리자" } else { "일원" }.to_owned(),
                    format!(
                        "<form method=\"post\" action=\"/admin/users\">{hidden}<input type=\"hidden\" name=\"role\" value=\"{kept}\">\
                         <button class=\"link\">다시 켜기</button></form>"
                    ),
                )
            };
            let state = if pending { "승인 대기" } else if *active { "사용 중" } else { "꺼짐" };
            format!("<tr><td>{name}</td><td>{email}</td><td class=\"actions\">{role}</td><td class=\"when\">{state}</td><td class=\"actions\">{action}</td></tr>")
        })
        .collect();
    let body = format!(
        "<div class=\"head\"><div><h1>구성원</h1>\
         <p class=\"lede\">승인했거나 직접 추가한 계정만 들어옵니다. 처음 로그인한 계정은 승인 대기로 올라옵니다. 일원은 모든 문서를 보고 자기 문서를 고칩니다. 관리자는 모든 문서와 설문 응답, 구성원을 관리합니다.</p></div></div>\
         <form class=\"invite\" method=\"post\" action=\"/admin/users\">\
         <input type=\"email\" name=\"email\" placeholder=\"Google 계정 메일\" aria-label=\"Google 계정 메일\" required maxlength=\"254\">\
         <input type=\"text\" name=\"name\" placeholder=\"이름\" aria-label=\"이름\" required maxlength=\"50\">\
         <select name=\"role\" aria-label=\"역할\">{}</select><button class=\"btn\">추가</button></form>\
         <div class=\"table-wrap members\"><table><thead><tr><th>이름</th><th>메일</th><th>역할</th><th>상태</th>\
         <th><span class=\"visually-hidden\">할 일</span></th></tr></thead><tbody>{rows}</tbody></table></div>",
        role_options("member")
    );
    shell(&app, &me, "/admin/users", &body).into_response()
}

#[derive(Deserialize)]
pub struct MemberForm {
    email: String,
    role: String,
    /// 있으면 새로 추가, 없으면 기존 사람의 역할 변경·끄기다.
    name: Option<String>,
}

// 화면에서 넣는 메일은 흔한 글자만 받는다. 따옴표 같은 글자는 다른 화면의 스크립트 문구를 깨뜨린다.
fn plain_email(e: &str) -> bool {
    let ok = |s: &str, extra: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    e.len() <= 254 && e.split_once('@').is_some_and(|(a, d)| ok(a, "._%+-") && ok(d, ".-") && d.contains('.'))
}

fn refuse(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, page(&format!("{msg} <a href=\"/admin/users\">구성원으로</a>"))).into_response()
}

pub async fn admin_users_save(
    State(app): State<AppState>,
    jar: PrivateCookieJar,
    axum::Form(form): axum::Form<MemberForm>,
) -> Response {
    let me = match current_user(&app, &jar) {
        Ok(u) if u.is_admin() => u,
        Ok(_) => return admin_only(),
        Err(r) => return r,
    };
    let email = form.email.trim().to_lowercase();
    let role = form.role.as_str();
    // 본인을 막으면 관리자가 0명이 되지 않는다.
    if email == me.email {
        return refuse("본인 계정은 바꿀 수 없습니다.");
    }
    if role == "approve" {
        return match app.users.approve(&email) {
            Ok(true) => {
                log!("구성원 승인: {} 가 {email}", me.email);
                crate::mail::approved(email, app.base_url.clone());
                Redirect::to("/admin/users").into_response()
            }
            Ok(false) => refuse("승인 대기 중인 계정이 아닙니다."),
            Err(e) => {
                log!("구성원 승인 실패: {e}");
                refuse("바꾸지 못했습니다.")
            }
        };
    }
    let done = match form.name.as_deref().map(str::trim) {
        Some(name) => {
            if !plain_email(&email) || name.is_empty() || name.chars().count() > 50 || !matches!(role, "admin" | "member") {
                return refuse("메일, 이름(50자까지), 역할을 확인해 주세요.");
            }
            match app.users.add(&email, name, role) {
                Ok(false) => return refuse("이미 있는 계정입니다. 목록에서 바꿔 주세요."),
                other => other.map(drop),
            }
        }
        None => app.users.set(&email, role, None),
    };
    match done {
        Ok(()) => {
            log!("구성원 변경: {} 가 {email} 을 {role}", me.email);
            Redirect::to("/admin/users").into_response()
        }
        Err(e) => {
            log!("구성원 변경 실패: {e}");
            refuse("바꾸지 못했습니다.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 실제 직원이 아닌 가짜 데이터다.
    const SAMPLE: &str = r#"{"users":[
        {"First Name [Required]":"길동","Last Name [Required]":"홍","Email Address [Required]":"Hong@Example.com","Status [READ ONLY]":"Active"},
        {"First Name [Required]":"철수","Last Name [Required]":"김","Email Address [Required]":"kim@example.com","Status [READ ONLY]":"Suspended"}
    ]}"#;

    fn db() -> Users {
        Users::open(":memory:").unwrap()
    }

    #[test]
    fn active_user_is_found_case_insensitively() {
        let users = db();
        assert_eq!(users.import(SAMPLE).unwrap(), 2);
        let u = users.find_active("HONG@example.com").unwrap().unwrap();
        assert_eq!(u.name, "홍길동");
        assert_eq!(u.email, "hong@example.com");
    }

    #[test]
    fn suspended_and_unknown_users_are_rejected() {
        let users = db();
        users.import(SAMPLE).unwrap();
        assert!(users.find_active("kim@example.com").unwrap().is_none());
        assert!(users.find_active("nobody@example.com").unwrap().is_none());
    }

    #[test]
    fn 파일에_없는_계정을_끄고_역할을_바꾼다() {
        let users = db();
        users.import(SAMPLE).unwrap();
        users.set("Me@Gmail.com", "admin", Some("나")).unwrap();
        assert!(users.find_active("me@gmail.com").unwrap().unwrap().is_admin());
        assert_eq!(users.deactivate_missing(SAMPLE).unwrap(), ["me@gmail.com"]);
        assert!(users.find_active("me@gmail.com").unwrap().is_none());
        assert!(users.find_active("hong@example.com").unwrap().is_some(), "파일에 있는 사람은 그대로");
        users.set("me@gmail.com", "member", None).unwrap();
        assert!(!users.find_active("me@gmail.com").unwrap().unwrap().is_admin());
        users.set("hong@example.com", "off", None).unwrap();
        assert!(users.find_active("hong@example.com").unwrap().is_none());
        assert!(users.set("nobody@x.com", "member", None).is_err(), "없는 사람은 이름이 필요하다");
        assert!(users.set("hong@example.com", "boss", None).is_err());
    }

    #[test]
    fn 모르는_계정은_승인_대기가_되고_승인해야_들어온다() {
        let users = db();
        users.import(SAMPLE).unwrap();
        assert_eq!(users.request("New@x.com", "새로").unwrap(), Access::Pending);
        assert_eq!(users.request("new@x.com", "새로").unwrap(), Access::Pending);
        assert!(users.find_active("new@x.com").unwrap().is_none());
        assert_eq!(users.pending_count().unwrap(), 1);
        assert_eq!(users.request("kim@example.com", "김").unwrap(), Access::Off, "꺼진 계정은 다시 요청하지 못한다");

        assert!(users.approve("new@x.com").unwrap());
        assert!(!users.approve("new@x.com").unwrap(), "두 번 눌러도 메일은 한 번");
        assert!(!users.approve("kim@example.com").unwrap(), "대기가 아니면 승인하지 않는다");
        assert_eq!(users.find_active("new@x.com").unwrap().unwrap().role, "member");

        // 거절은 끄기다. 다시 요청해도 대기로 돌아가지 않는다.
        users.request("no@x.com", "노").unwrap();
        users.set("no@x.com", "off", None).unwrap();
        assert_eq!(users.request("no@x.com", "노").unwrap(), Access::Off);
        assert_eq!(users.pending_count().unwrap(), 0);

        // 대기 중인 사람이 내보내기 파일에 있으면 일원이 된다.
        users.request("hong2@x.com", "홍").unwrap();
        users.import(&SAMPLE.replace("Hong@Example.com", "hong2@x.com")).unwrap();
        assert_eq!(users.find_active("hong2@x.com").unwrap().unwrap().role, "member");

        for i in 0..MAX_PENDING {
            assert_eq!(users.request(&format!("s{i}@x.com"), "s").unwrap(), Access::Pending);
        }
        assert_eq!(users.request("over@x.com", "o").unwrap(), Access::Full);
        assert_eq!(users.request("s0@x.com", "s").unwrap(), Access::Pending);
    }

    #[test]
    fn reimport_keeps_department_and_role() {
        let users = db();
        users.import(SAMPLE).unwrap();
        users
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE users SET department = 'IT', role = 'admin' WHERE email = 'hong@example.com'",
                [],
            )
            .unwrap();
        users.import(SAMPLE).unwrap();
        let (dept, role): (String, String) = users
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT department, role FROM users WHERE email = 'hong@example.com'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((dept.as_str(), role.as_str()), ("IT", "admin"));
    }
}
