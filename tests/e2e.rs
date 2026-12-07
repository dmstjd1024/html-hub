//! E2E: 실제 바이너리를 임시 DB·파일 폴더와 빈 포트로 띄우고 HTTP 로 PRD 인수 조건을 확인한다.
//! 구글 로그인은 자동화할 수 없어서, 서버와 같은 SESSION_KEY 로 세션 쿠키를 직접 암호화해 쓴다.
//! 서버가 켜질 때 구글 OIDC 설정을 받아오므로 네트워크가 필요하다.
//! 실행: cargo test --test e2e

use axum::response::IntoResponse;
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar};
use openidconnect::reqwest::{self, StatusCode, header};
use openidconnect::url::form_urlencoded;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SESSION_KEY: &str = "e2e-session-key-0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const BIN: &str = env!("CARGO_BIN_EXE_html-hub");
const MAX_BYTES: usize = 10 * 1024 * 1024;

const OWNER: &str = "owner@e2e.test";
const OTHER: &str = "other@e2e.test";
const ADMIN: &str = "admin@e2e.test";
const GONE: &str = "gone@e2e.test";
const STRANGER: &str = "stranger@e2e.test";

struct Server {
    child: Child,
    base: String,
    dir: PathBuf,
    http: reqwest::Client,
}

struct Res {
    status: StatusCode,
    headers: header::HeaderMap,
    body: String,
}

impl Res {
    fn location(&self) -> &str {
        self.headers.get(header::LOCATION).map(|v| v.to_str().unwrap()).unwrap_or("")
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl Server {
    async fn start() -> Self {
        // 시계만으로는 병렬 테스트끼리 이름이 겹친다 (macOS 는 마이크로초 단위). 순번을 붙인다.
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("html-hub-e2e-{}-{seq}-{}", std::process::id(), now_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("h.db");

        // 명단은 실제 CLI(import-users)로 넣는다. 퇴사자는 비활성, 관리자는 DB 에서 직접 지정한다 (정책서 D2-1).
        let export = serde_json::json!({ "users": [
            { "First Name [Required]": "올림", "Last Name [Required]": "김", "Email Address [Required]": OWNER, "Status [READ ONLY]": "Active" },
            { "First Name [Required]": "다른", "Last Name [Required]": "이", "Email Address [Required]": OTHER, "Status [READ ONLY]": "Active" },
            { "First Name [Required]": "관리", "Last Name [Required]": "박", "Email Address [Required]": ADMIN, "Status [READ ONLY]": "Active" },
            { "First Name [Required]": "퇴사", "Last Name [Required]": "최", "Email Address [Required]": GONE, "Status [READ ONLY]": "Suspended" },
        ]});
        let json = dir.join("users.json");
        std::fs::write(&json, export.to_string()).unwrap();
        let out = Command::new(BIN).arg("import-users").arg(&json).env("DATABASE_PATH", &db).output().unwrap();
        assert!(out.status.success(), "import-users 실패: {}", String::from_utf8_lossy(&out.stderr));
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("UPDATE users SET role = 'admin' WHERE email = ?1", [ADMIN])
            .unwrap();

        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        // 빈 포트를 고른 뒤 놓는 사이에 병렬 테스트가 같은 포트를 잡을 수 있다.
        // 서버마다 다른 client_id 를 주고 /login 리다이렉트로 내 서버인지 확인한다. 못 뜨면 다른 포트로 다시 띄운다.
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let base = format!("http://127.0.0.1:{port}");
            let client_id = format!("e2e-{port}-{}", now_nanos());
            let child = Command::new(BIN)
                .env("SESSION_KEY", SESSION_KEY)
                .env("GOOGLE_CLIENT_ID", &client_id)
                .env("GOOGLE_CLIENT_SECRET", "e2e-secret")
                .env("BASE_URL", &base)
                .env("BIND_ADDR", format!("127.0.0.1:{port}"))
                .env("DATABASE_PATH", &db)
                .env("FILES_DIR", dir.join("files"))
                .stdout(Stdio::null())
                // 서버 로그가 필요하면 E2E_LOG=1 로 돌린다.
                .stderr(if std::env::var_os("E2E_LOG").is_some() { Stdio::inherit() } else { Stdio::null() })
                .spawn()
                .unwrap();
            let mut s = Server { child, base, dir: dir.clone(), http: http.clone() };
            for _ in 0..150 {
                if s.child.try_wait().unwrap().is_some() {
                    break; // 포트를 뺏겨 서버가 끝났다
                }
                if let Ok(r) = s.http.get(format!("{}/login", s.base)).send().await {
                    let to = r.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default();
                    if to.contains(&format!("client_id={client_id}")) {
                        return s;
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            // 다음 시도에서 같은 폴더를 다시 쓰므로 지우지 않고 프로세스만 끝낸다.
            let _ = s.child.kill();
            let _ = s.child.wait();
            std::mem::forget(s);
        }
        panic!("서버가 뜨지 않았다 (구글 OIDC 설정을 받으려면 네트워크가 필요하다)");
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("h.db")).unwrap()
    }

    /// 서버와 같은 키로 암호화한 세션 쿠키 ("이메일|만료시각").
    fn login(&self, email: &str) -> String {
        let jar = PrivateCookieJar::new(Key::from(SESSION_KEY.as_bytes()))
            .add(Cookie::new("session", format!("{email}|{}", now() + 3600)));
        let res = jar.into_response();
        let set = res.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap();
        set.split(';').next().unwrap().to_owned()
    }

    async fn send(&self, req: reqwest::RequestBuilder, cookie: Option<&str>) -> Res {
        let req = match cookie {
            Some(c) => req.header(header::COOKIE, c),
            None => req,
        };
        let r = req.send().await.unwrap();
        let status = r.status();
        let headers = r.headers().clone();
        let body = r.text().await.unwrap();
        Res { status, headers, body }
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Res {
        self.send(self.http.get(format!("{}{path}", self.base)), cookie).await
    }

    async fn post(&self, path: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> Res {
        let body: String = form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        // 브라우저처럼 같은 사이트의 화면에서 보낸 요청이라는 Origin 을 붙인다.
        let req = self
            .http
            .post(format!("{}{path}", self.base))
            .header(header::ORIGIN, &self.base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        self.send(req, cookie).await
    }

    async fn multipart(&self, path: &str, cookie: Option<&str>, bearer: Option<&str>, fields: &[(&str, &str)], file: Option<(&str, &[u8])>) -> Res {
        let boundary = "e2eBoundary7MA4YWxkTrZu0gW";
        let mut body = Vec::new();
        for (k, v) in fields {
            body.extend(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
        }
        if let Some((name, bytes)) = file {
            body.extend(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: text/html\r\n\r\n")
                    .as_bytes(),
            );
            body.extend(bytes);
            body.extend(b"\r\n");
        }
        body.extend(format!("--{boundary}--\r\n").as_bytes());
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .body(body);
        if let Some(t) = bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        // 쿠키로 보내는 요청은 브라우저 화면에서 온 것처럼 Origin 을 붙인다. 토큰 API(도구)는 붙이지 않는다.
        if cookie.is_some() {
            req = req.header(header::ORIGIN, &self.base);
        }
        self.send(req, cookie).await
    }

    /// 웹으로 올리고 문서 번호를 돌려준다.
    async fn upload(&self, cookie: &str, title: &str, project: &str, html: &str) -> String {
        let r = self
            .multipart("/upload", Some(cookie), None, &[("title", title), ("project", project)], Some(("doc.html", html.as_bytes())))
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "올리기 실패: {}", r.body);
        r.location().strip_prefix("/uploaded/").expect("올린 뒤 /uploaded/<번호> 로 가야 한다").to_owned()
    }

    async fn doc_count(&self) -> i64 {
        self.db().query_row("SELECT COUNT(*) FROM documents", [], |r| r.get(0)).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn now_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
}

/// 내보낸 문서에서 서버가 붙인 저장소 대체 코드를 뺀 원본. 대체 코드가 없으면 실패한다.
fn original(body: &str) -> String {
    let start = body.find("<script>(function(){function m()").expect("저장소 대체 코드가 붙어 있어야 한다");
    let end = start + body[start..].find("</script>").unwrap() + "</script>".len();
    format!("{}{}", &body[..start], &body[end..])
}

/// 목록 표의 제목 칸들 (`<a class="doc-title" href="/d/..">제목</a>`), 위에서부터. 옆 패널의 링크는 세지 않는다.
fn listed_titles(body: &str) -> Vec<String> {
    body.split("<a class=\"doc-title\" href=\"/d/")
        .skip(1)
        .map(|s| s.split_once("\">").unwrap().1.split_once("</a>").unwrap().0.to_owned())
        .collect()
}

// ---------- 공개 화면과 로그인 ----------

#[tokio::test]
async fn 공개_화면은_healthz_privacy_terms_login_뿐이다() {
    let s = Server::start().await;
    assert_eq!(s.get("/healthz", None).await.body, "ok");
    assert_eq!(s.get("/privacy", None).await.status, StatusCode::OK);
    assert_eq!(s.get("/terms", None).await.status, StatusCode::OK);
    // 첫 화면은 구글로 바로 넘기지 않고 로그인 버튼이 있는 안내를 보여 준다.
    let r = s.get("/", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("href=\"/login\"") && r.body.contains("Google 계정으로 로그인"), "{}", r.body);
    for path in ["/upload", "/tokens", "/admin/hidden", "/admin/tokens", "/admin/users"] {
        let r = s.get(path, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path} 는 로그인이 필요하다");
        assert!(r.location().starts_with("/login"), "{path}: {}", r.location());
    }

    // 로그인 시작은 구글로 보내고, 로그인 중 상태 쿠키는 30분 산다.
    let r = s.get("/login", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("https://accounts.google.com/"), "{}", r.location());
    // 구글이 마지막에 쓴 계정(예: 개인 Gmail)으로 조용히 넘기지 않게 늘 계정 선택 화면을 띄운다.
    assert!(r.location().contains("prompt=select_account"), "{}", r.location());
    let set = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set.starts_with("oauth=") && set.contains("Max-Age=1800") && set.contains("HttpOnly"), "{set}");
}

#[tokio::test]
async fn 명단에_없거나_비활성인_계정은_들어오지_못한다() {
    let s = Server::start().await;
    for email in [STRANGER, GONE] {
        let r = s.get("/", Some(&s.login(email))).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{email}");
        assert_eq!(r.location(), "/login");
    }
    // 위조한 쿠키(다른 키)는 로그인으로 취급하지 않는다.
    let r = s.get("/upload", Some("session=forged-value")).await;
    assert!(r.location().starts_with("/login"));
    assert!(s.get("/", Some("session=forged-value")).await.body.contains("Google 계정으로 로그인"));
    assert_eq!(s.get("/", Some(&s.login(OWNER))).await.status, StatusCode::OK);
}

#[tokio::test]
async fn 로그아웃하면_세션_쿠키를_지운다() {
    let s = Server::start().await;
    let r = s.post("/logout", Some(&s.login(OWNER)), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("로그아웃되었습니다"));
    let cleared = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().starts_with("session=") && v.to_str().unwrap().contains("Max-Age=0"));
    assert!(cleared, "세션 쿠키를 만료시켜야 한다");
}

// ---------- R1-1 웹으로 올리기 ----------

#[tokio::test]
async fn r1_1_올리기_화면과_입력_검사() {
    let s = Server::start().await;
    let me = s.login(OWNER);

    let page = s.get("/upload", Some(&me)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("전 직원이 볼 수 있습니다"), "공개 범위 안내 문구");

    let html: &[u8] = b"<p>hi</p>";
    let long_title = "가".repeat(201);
    let cases: Vec<(&str, Option<(&str, Vec<u8>)>, &str)> = vec![
        ("", Some(("a.html", html.to_vec())), "제목을 입력해 주세요"),
        ("제목", Some(("a.txt", html.to_vec())), ".html, .md, .svg, .mmd, .jsx 파일만"),
        ("제목", Some(("a.html", vec![])), "파일을 선택해 주세요"),
        ("제목", None, "파일을 선택해 주세요"),
        ("제목", Some(("big.html", vec![b'a'; MAX_BYTES + 1])), "10MB"),
        (&long_title, Some(("a.html", html.to_vec())), "200자"),
    ];
    for (title, file, msg) in &cases {
        let r = s
            .multipart("/upload", Some(&me), None, &[("title", title), ("project", "P")], file.as_ref().map(|(n, b)| (*n, b.as_slice())))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{msg}");
        assert!(r.body.contains(msg), "안내 문구 '{msg}' 가 없다");
    }
    // 본문 한도를 크게 넘는 요청은 거부된다. 서버가 본문을 다 받기 전에 400 을 보내고 연결을 닫으면
    // 클라이언트에는 연결 오류로 보일 수 있다 (병렬 실행 중 한 번 관찰). 둘 다 거부로 본다.
    let boundary = "e2eBig";
    let mut big = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.html\"\r\n\r\n").into_bytes();
    big.extend(vec![b'a'; 11 * 1024 * 1024]);
    big.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    let res = s
        .http
        .post(format!("{}/upload", s.base))
        .header(header::COOKIE, &me)
        .header(header::ORIGIN, &s.base)
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(big)
        .send()
        .await;
    if let Ok(r) = res {
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(s.doc_count().await, 0, "거부된 요청은 저장되지 않는다");

    // .htm 과 대문자 확장자도 받는다.
    let r = s.multipart("/upload", Some(&me), None, &[("title", "htm")], Some(("A.HTM", html))).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // Claude 아티팩트의 다른 유형은 HTML 로 감싸 저장한다. Markdown 은 서버에서 그려 본문 검색에도 걸린다.
    let md = "# 회의록\n\n결정사항: 배포는 금요일\n".as_bytes();
    let r = s.multipart("/upload", Some(&me), None, &[("title", "md")], Some(("note.md", md))).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let id = r.location().rsplit('/').next().unwrap().to_owned();
    let body = original(&s.get(&format!("/d/{id}/raw"), Some(&me)).await.body);
    assert!(body.starts_with("<!doctype html>") && body.contains("<h1>회의록</h1>"), "{body}");
    assert_eq!(listed_titles(&s.get("/?q=금요일", Some(&me)).await.body), ["md"]);
    for name in ["a.svg", "a.mmd", "a.jsx"] {
        let r = s.multipart("/upload", Some(&me), None, &[("title", name)], Some((name, b"<svg/>"))).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{name}");
    }
}

#[tokio::test]
async fn r1_1_올리면_추측할_수_없는_링크가_나오고_같은_제목도_따로_저장된다() {
    let s = Server::start().await;
    let me = s.login(OWNER);
    let a = s.upload(&me, "같은 제목", "P", "<p>1</p>").await;
    let b = s.upload(&me, "같은 제목", "P", "<p>2</p>").await;
    assert_ne!(a, b);
    assert!(a.len() >= 22 && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "{a}");
    assert_eq!(s.doc_count().await, 2);

    // 올린 직후 화면: 사이트 주소까지 붙인 전체 링크와 복사 버튼.
    let r = s.get(&format!("/uploaded/{a}"), Some(&me)).await;
    assert!(r.body.contains(&format!("value=\"{}/d/{a}\"", s.base)), "전체 링크");
    assert!(r.body.contains("링크 복사"));

    // 기록: 올린 사람·프로젝트가 DB 에, 파일은 파일 폴더에.
    let (who, project): (String, String) = s
        .db()
        .query_row("SELECT uploader_name, project FROM documents WHERE id = ?1", [&a], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!((who.as_str(), project.as_str()), ("김올림", "P"));
    assert!(std::fs::read_dir(s.dir.join("files")).unwrap().count() >= 2);
}

// ---------- R1-2 링크로 열기 ----------

#[tokio::test]
async fn r1_2_링크로_열기() {
    let s = Server::start().await;
    let me = s.login(OWNER);
    let html = "<!doctype html><p id=t>문서</p><script>document.cookie</script>";
    let id = s.upload(&me, "열기", "", html).await;

    // 로그인 전이면 로그인 뒤 같은 문서로 돌아오게 보낸다.
    let r = s.get(&format!("/d/{id}"), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), format!("/login?next=/d/{id}"));

    // 명단에 없는 계정은 보지 못한다.
    assert_eq!(s.get(&format!("/d/{id}"), Some(&s.login(STRANGER))).await.location(), "/login");

    // 문서 링크는 앱 틀이고, 문서는 격리된 iframe(/raw)으로 들어간다.
    let frame = s.get(&format!("/d/{id}"), Some(&me)).await;
    assert_eq!(frame.status, StatusCode::OK);
    assert!(frame.body.contains(&format!("<iframe id=\"doc\" src=\"/d/{id}/raw\"")) && frame.body.contains("<title>열기</title>"), "{}", frame.body);
    let sandbox = frame.body.split("sandbox=\"").nth(1).unwrap().split('"').next().unwrap();
    assert!(sandbox.contains("allow-scripts") && !sandbox.contains("allow-same-origin") && !sandbox.contains("allow-top-navigation"), "{sandbox}");
    assert_eq!(frame.headers[header::CACHE_CONTROL], "private, no-store", "로그인 화면은 캐시하지 않는다");
    assert_eq!(frame.headers[header::X_FRAME_OPTIONS], "SAMEORIGIN", "다른 사이트·올린 문서가 앱 화면을 겹쳐 띄우지 못한다");
    assert_eq!(s.get(&format!("/d/{id}/raw"), None).await.location(), format!("/login?next=/d/{id}"));

    // 다른 직원도 볼 수 있다 (프로젝트는 열람 범위를 나누지 않는다).
    for who in [OWNER, OTHER] {
        let r = s.get(&format!("/d/{id}/raw"), Some(&s.login(who))).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(original(&r.body), html, "올린 내용 그대로 (대체 코드는 doctype 뒤에만)");
        assert!(r.body.starts_with("<!doctype html><script>"), "doctype 이 맨 앞");
        let csp = r.headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
        assert!(csp.starts_with("sandbox allow-scripts") && csp.contains("allow-popups") && csp.contains("allow-modals"), "{csp}");
        assert!(!csp.contains("allow-same-origin") && !csp.contains("allow-top-navigation"), "문서 속 JS 가 앱 쿠키·세션을 쓰지 못하게 격리");
        assert_eq!(r.headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        // Cloudflare 가 분석 스크립트를 끼워 넣지 않게 한다.
        assert!(r.headers.get(header::CACHE_CONTROL).unwrap().to_str().unwrap().contains("no-transform"));
    }

    // 없는 번호는 안내만.
    let r = s.get("/d/없는번호", Some(&me)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("없는 문서"));

    // 열람은 문서 번호와 시각만 남는다 (북극성 지표). 앱 틀을 연 번만 세고, 틀 안의 원본(/raw)은 세지 않는다.
    let views: i64 = s.db().query_row("SELECT COUNT(*) FROM views WHERE doc_id = ?1", [&id], |r| r.get(0)).unwrap();
    assert_eq!(views, 1);
}

// ---------- R1-3·4 목록, 검색, 프로젝트, 쪽 나누기 ----------

#[tokio::test]
async fn r1_3_목록은_최신순이고_제목_올린사람_본문으로_찾는다() {
    let s = Server::start().await;
    let (owner, other) = (s.login(OWNER), s.login(OTHER));
    s.upload(&owner, "월간 보고", "A", "<p>분기 매출 요약</p><script>숨은글자</script>").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    s.upload(&other, "설계 메모", "B", "<p>아키텍처</p>").await;

    let r = s.get("/", Some(&owner)).await;
    assert_eq!(listed_titles(&r.body), ["설계 메모", "월간 보고"], "최신순");
    for col in ["<span class=\"tag\">A</span>", "<span class=\"tag\">B</span>", "class=\"by\">김올림<time", "class=\"by\">이다른<time"] {
        assert!(r.body.contains(col), "목록에 {col}");
    }

    let find = |q: &str| format!("/?q={}", enc(q));
    assert_eq!(listed_titles(&s.get(&find("보고"), Some(&owner)).await.body), ["월간 보고"]);
    assert_eq!(listed_titles(&s.get(&find("이다른"), Some(&owner)).await.body), ["설계 메모"]);
    assert_eq!(listed_titles(&s.get(&find("%"), Some(&owner)).await.body), Vec::<String>::new(), "% 는 글자로 찾는다");

    // 본문 검색: 보이는 글자만, 걸리면 주변 글자를 발췌로 보여 준다.
    let r = s.get(&find("매출"), Some(&owner)).await;
    assert_eq!(listed_titles(&r.body), ["월간 보고"]);
    assert!(r.body.contains("<span class=\"excerpt\">분기 매출 요약</span>"), "발췌 (잘리지 않았으면 … 없음)");
    assert!(r.body.contains("찾은 문서 1개") && r.body.contains("조건 지우기"), "검색 결과 줄");
    assert!(listed_titles(&s.get(&find("숨은글자"), Some(&owner)).await.body).is_empty(), "script 안은 찾지 않는다");
    assert!(!s.get(&find("보고"), Some(&owner)).await.body.contains("class=\"excerpt\""), "제목으로만 걸리면 발췌 없음");

    let none = s.get(&find("없는검색어"), Some(&owner)).await;
    assert!(none.body.contains("문서가 없습니다"));
}

#[tokio::test]
async fn r1_4_프로젝트를_고르면_그_프로젝트만_보인다() {
    let s = Server::start().await;
    let me = s.login(OWNER);
    s.upload(&me, "가", "A", "<p>1</p>").await;
    s.upload(&me, "나", "B", "<p>2</p>").await;
    s.upload(&me, "다", "", "<p>3</p>").await;

    let r = s.get("/?project=A", Some(&me)).await;
    assert_eq!(listed_titles(&r.body), ["가"]);
    assert!(r.body.contains("aria-current=\"true\">A<span class=\"n\">1</span></a>"), "고른 칩과 문서 수");
    assert!(r.body.contains("href=\"/?project=B\">B<span class=\"n\">1</span></a>"));
    let all = s.get("/", Some(&me)).await.body;
    assert!(all.contains("<span class=\"tag none\">미분류</span>"));
    assert!(all.contains("href=\"/?unfiled=1\">미분류<span class=\"n\">1</span></a>"), "미분류 칩");
    assert!(all.contains("aria-current=\"true\">모든 프로젝트<span class=\"n\">3</span></a>"));
    assert_eq!(listed_titles(&s.get("/?unfiled=1", Some(&me)).await.body), ["다"], "미분류만");

    // 올리기 화면은 기존 프로젝트를 제안한다.
    let up = s.get("/upload", Some(&me)).await.body;
    assert!(up.contains("<option value=\"A\">") && up.contains("<option value=\"B\">"));
}

#[tokio::test]
async fn 목록은_50개씩_쪽을_나누고_검색어를_유지한다() {
    let s = Server::start().await;
    let me = s.login(OWNER);
    for i in 0..51 {
        s.upload(&me, &format!("문서{i:02}"), "P", "<p>x</p>").await;
    }
    let first = s.get("/", Some(&me)).await;
    assert_eq!(listed_titles(&first.body).len(), 50);
    assert!(first.body.contains("<button name=\"page\" value=\"2\">다음</button>"));
    assert!(!first.body.contains(">이전<"));

    let second = s.get("/?q=%EB%AC%B8%EC%84%9C&project=P&page=2", Some(&me)).await;
    assert_eq!(listed_titles(&second.body).len(), 1);
    assert!(second.body.contains("<button name=\"page\" value=\"1\">이전</button>"));
    assert!(second.body.contains("name=\"q\" value=\"문서\"") && second.body.contains("name=\"project\" value=\"P\""), "쪽을 옮겨도 검색어 유지");

    assert_eq!(listed_titles(&s.get("/?page=-5", Some(&me)).await.body).len(), 50, "이상한 쪽 번호는 1쪽");
}

// ---------- R1-5 삭제(숨김), 관리자 살리기 ----------

#[tokio::test]
async fn r1_5_삭제는_올린_사람과_관리자만_하고_화면에서만_숨긴다() {
    let s = Server::start().await;
    let (owner, other, admin) = (s.login(OWNER), s.login(OTHER), s.login(ADMIN));
    let a = s.upload(&owner, "올린이 문서", "", "<p>a</p>").await;
    let b = s.upload(&other, "남의 문서", "", "<p>b</p>").await;

    // 삭제 단추는 올린 사람과 관리자에게만.
    let del = |id: &str| format!("action=\"/d/{id}/delete\"");
    assert!(s.get("/", Some(&owner)).await.body.contains(&del(&a)));
    assert!(!s.get("/", Some(&other)).await.body.contains(&del(&a)));
    assert!(s.get("/", Some(&admin)).await.body.contains(&del(&a)));

    // 다른 직원이 요청을 직접 보내도 거부.
    assert_eq!(s.post(&format!("/d/{a}/delete"), Some(&other), &[]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.get(&format!("/d/{a}"), Some(&other)).await.status, StatusCode::OK);

    // 올린 사람 삭제, 관리자의 남의 문서 삭제.
    assert_eq!(s.post(&format!("/d/{a}/delete"), Some(&owner), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(s.post(&format!("/d/{b}/delete"), Some(&admin), &[]).await.status, StatusCode::SEE_OTHER);
    for id in [&a, &b] {
        let r = s.get(&format!("/d/{id}"), Some(&owner)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert!(r.body.contains("없는 문서"));
    }
    assert!(listed_titles(&s.get("/", Some(&owner)).await.body).is_empty());
    assert!(listed_titles(&s.get(&format!("/?q={}", enc("문서")), Some(&owner)).await.body).is_empty());
    // 기록과 파일은 남는다.
    assert_eq!(s.doc_count().await, 2);
    assert!(s.dir.join("files").join(format!("{a}.html")).exists());

    // 관리자 링크·화면: 일반 직원에게는 없다.
    assert!(!s.get("/", Some(&owner)).await.body.contains("/admin/hidden"));
    assert!(s.get("/", Some(&admin)).await.body.contains("/admin/hidden"));
    assert_eq!(s.get("/admin/hidden", Some(&owner)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post(&format!("/d/{a}/unhide"), Some(&owner), &[]).await.status, StatusCode::FORBIDDEN);

    // 관리자가 살리면 목록과 링크가 돌아온다 (D4-1).
    let hidden = s.get("/admin/hidden", Some(&admin)).await.body;
    assert!(hidden.contains("올린이 문서") && hidden.contains("남의 문서"));
    assert_eq!(s.post(&format!("/d/{a}/unhide"), Some(&admin), &[]).await.location(), "/admin/hidden");
    assert_eq!(s.get(&format!("/d/{a}"), Some(&owner)).await.status, StatusCode::OK);
    assert_eq!(listed_titles(&s.get("/", Some(&owner)).await.body), ["올린이 문서"]);
    assert_eq!(s.post(&format!("/d/{a}/unhide"), Some(&admin), &[]).await.status, StatusCode::NOT_FOUND, "숨기지 않은 문서");
}

// ---------- R2 새 버전 교체, 이력, 되돌리기 ----------

#[tokio::test]
async fn r2_새_버전_교체_이력_되돌리기() {
    let s = Server::start().await;
    let (owner, other) = (s.login(OWNER), s.login(OTHER));
    let id = s.upload(&owner, "버전 문서", "", "<p>v1 첫내용</p>").await;
    let replace = |cookie: &str, name: &str, html: &str| {
        let (cookie, name, html, id) = (cookie.to_owned(), name.to_owned(), html.to_owned(), id.clone());
        let s = &s;
        async move { s.multipart(&format!("/d/{id}/replace"), Some(&cookie), None, &[], Some((&name, html.as_bytes()))).await }
    };

    assert_eq!(replace(&other, "v.html", "<p>남이</p>").await.status, StatusCode::FORBIDDEN);
    assert_eq!(replace(&owner, "v.txt", "<p>x</p>").await.status, StatusCode::BAD_REQUEST);
    let r = replace(&owner, "v.html", "<p>v2 새내용</p>").await;
    assert_eq!(r.location(), format!("/d/{id}/history"));

    assert_eq!(original(&s.get(&format!("/d/{id}/raw"), Some(&other)).await.body), "<p>v2 새내용</p>", "링크는 그대로, 내용은 새 버전");
    assert_eq!(original(&s.get(&format!("/d/{id}/v/1"), Some(&other)).await.body), "<p>v1 첫내용</p>");
    assert_eq!(s.get(&format!("/d/{id}/v/9"), Some(&other)).await.status, StatusCode::NOT_FOUND);
    let hist = s.get(&format!("/d/{id}/history"), Some(&other)).await.body;
    assert!(hist.contains(&format!("/d/{id}/v/1")) && hist.contains(&format!("/d/{id}/v/2")));

    // 본문 검색은 현재 버전만.
    assert!(listed_titles(&s.get(&format!("/?q={}", enc("첫내용")), Some(&owner)).await.body).is_empty());
    assert_eq!(listed_titles(&s.get(&format!("/?q={}", enc("새내용")), Some(&owner)).await.body), ["버전 문서"]);

    // 되돌리기: 올린 사람만, 옛 내용이 새 버전(3)으로 쌓인다.
    assert_eq!(s.post(&format!("/d/{id}/restore/1"), Some(&other), &[]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post(&format!("/d/{id}/restore/1"), Some(&owner), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(original(&s.get(&format!("/d/{id}/raw"), Some(&owner)).await.body), "<p>v1 첫내용</p>");
    assert!(s.get(&format!("/d/{id}/history"), Some(&owner)).await.body.contains(&format!("/d/{id}/v/3")));
    assert_eq!(s.post(&format!("/d/{id}/restore/9"), Some(&owner), &[]).await.status, StatusCode::NOT_FOUND);
}

// ---------- R2 개인 토큰과 API 업로드, 관리자 토큰 폐기 ----------

async fn issue_token(s: &Server, cookie: &str) -> String {
    let r = s.post("/tokens", Some(cookie), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let start = r.body.find("hh_").expect("발급 화면에 토큰이 있어야 한다");
    r.body[start..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect()
}

#[tokio::test]
async fn r2_토큰으로_올리기() {
    let s = Server::start().await;
    let (owner, other) = (s.login(OWNER), s.login(OTHER));
    let html: &[u8] = b"<p>api</p>";
    let api = |token: Option<String>, title: &'static str, name: &'static str| {
        let s = &s;
        async move { s.multipart("/api/upload", None, token.as_deref(), &[("title", title), ("project", "API")], Some((name, html))).await }
    };

    let t1 = issue_token(&s, &owner).await;
    let r = api(Some(t1.clone()), "토큰 문서", "a.html").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let id = v["id"].as_str().unwrap();
    assert_eq!(v["url"], format!("{}/d/{id}", s.base));
    assert!(s.get("/", Some(&other)).await.body.contains("class=\"by\">김올림<time"), "토큰 주인 이름으로 기록");

    assert_eq!(api(None, "x", "a.html").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api(Some("hh_wrong".into()), "x", "a.html").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api(Some(t1.clone()), "", "a.html").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(api(Some(t1.clone()), "x", "a.txt").await.status, StatusCode::BAD_REQUEST);

    // 토큰은 올리기 전용이다. 쿠키 없이 토큰만으로는 목록에 못 들어간다.
    let r = s.send(s.http.get(format!("{}/", s.base)).header(header::AUTHORIZATION, format!("Bearer {t1}")), None).await;
    assert!(r.body.contains("Google 계정으로 로그인") && !r.body.contains("class=\"doc-title\""), "{}", r.body);

    // 서버에는 해시만 저장한다.
    let stored: String = s.db().query_row("SELECT hash FROM api_tokens LIMIT 1", [], |r| r.get(0)).unwrap();
    assert!(!stored.contains(&t1) && stored.len() == 64);

    // 재발급하면 이전 것은 폐기, 직접 폐기하면 401.
    let t2 = issue_token(&s, &owner).await;
    assert_eq!(api(Some(t1).clone(), "x", "a.html").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api(Some(t2.clone()), "x", "a.html").await.status, StatusCode::CREATED);
    assert!(s.get("/tokens", Some(&owner)).await.body.contains("발급된 액세스 키가 있습니다"));
    assert_eq!(s.post("/tokens/revoke", Some(&owner), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(api(Some(t2), "x", "a.html").await.status, StatusCode::UNAUTHORIZED);

    // 비활성화된 직원의 토큰은 쓸 수 없다.
    let t3 = issue_token(&s, &other).await;
    s.db().execute("UPDATE users SET active = 0 WHERE email = ?1", [OTHER]).unwrap();
    assert_eq!(api(Some(t3), "x", "a.html").await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn 관리자는_직원_토큰을_보고_폐기한다() {
    let s = Server::start().await;
    let (owner, admin) = (s.login(OWNER), s.login(ADMIN));
    let token = issue_token(&s, &owner).await;

    assert_eq!(s.get("/admin/tokens", Some(&owner)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post("/admin/tokens/revoke", Some(&owner), &[("email", OWNER)]).await.status, StatusCode::FORBIDDEN);
    assert!(s.get("/", Some(&admin)).await.body.contains("/admin/tokens"));

    let page = s.get("/admin/tokens", Some(&admin)).await.body;
    assert!(page.contains(OWNER) && !page.contains(&token), "토큰 값은 보이지 않는다");
    assert_eq!(s.post("/admin/tokens/revoke", Some(&admin), &[("email", OWNER)]).await.location(), "/admin/tokens");
    assert!(s.get("/admin/tokens", Some(&admin)).await.body.contains("발급된 키나 연결이 없습니다"));
    let r = s.multipart("/api/upload", None, Some(&token), &[("title", "x")], Some(("a.html", b"<p>x</p>"))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn 관리자는_구성원을_추가하고_역할을_바꾸고_끈다() {
    let s = Server::start().await;
    let (owner, admin) = (s.login(OWNER), s.login(ADMIN));
    const NEW: &str = "new@e2e.test";
    let add = [("email", " New@E2E.test "), ("name", "정새로"), ("role", "member")];

    assert_eq!(s.get("/admin/users", Some(&owner)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post("/admin/users", Some(&owner), &add).await.status, StatusCode::FORBIDDEN);
    assert!(!s.get("/", Some(&owner)).await.body.contains("/admin/users"));
    assert!(s.get("/", Some(&admin)).await.body.contains("/admin/users"));

    assert_eq!(s.post("/admin/users", Some(&admin), &add).await.location(), "/admin/users");
    let new = s.login(NEW);
    assert_eq!(s.get("/upload", Some(&new)).await.status, StatusCode::OK);
    let page = s.get("/admin/users", Some(&admin)).await.body;
    assert!(page.contains(NEW) && page.contains("정새로") && page.contains(GONE));

    // 이미 있는 계정은 추가로 덮어쓰지 않는다. 이상한 메일·빈 이름·모르는 역할도 거절한다.
    for bad in [
        [("email", ADMIN), ("name", "x"), ("role", "member")],
        [("email", "a'b@e2e.test"), ("name", "x"), ("role", "member")],
        [("email", "no-at-sign"), ("name", "x"), ("role", "member")],
        [("email", "c@e2e.test"), ("name", "  "), ("role", "member")],
        [("email", "c@e2e.test"), ("name", "x"), ("role", "boss")],
    ] {
        assert_eq!(s.post("/admin/users", Some(&admin), &bad).await.status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // 본인은 못 바꾼다 (관리자가 0명이 되지 않게).
    for role in ["member", "off"] {
        assert_eq!(s.post("/admin/users", Some(&admin), &[("email", ADMIN), ("role", role)]).await.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(s.get("/admin/users", Some(&admin)).await.status, StatusCode::OK);

    assert_eq!(s.post("/admin/users", Some(&admin), &[("email", NEW), ("role", "admin")]).await.location(), "/admin/users");
    assert_eq!(s.get("/admin/users", Some(&new)).await.status, StatusCode::OK);

    let token = issue_token(&s, &new).await;
    assert_eq!(s.post("/admin/users", Some(&admin), &[("email", NEW), ("role", "off")]).await.location(), "/admin/users");
    assert_eq!(s.get("/upload", Some(&new)).await.location(), "/login");
    let r = s.multipart("/api/upload", None, Some(&token), &[("title", "x")], Some(("a.html", b"<p>x</p>"))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.post("/admin/users", Some(&admin), &[("email", NEW), ("role", "member")]).await.location(), "/admin/users");
    assert_eq!(s.get("/upload", Some(&new)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn 관리자가_승인_대기를_승인하거나_거절한다() {
    let s = Server::start().await;
    let (owner, admin) = (s.login(OWNER), s.login(ADMIN));
    // 구글 로그인은 흉내 낼 수 없어 로그인 때 생기는 대기 줄을 직접 넣는다 (넣는 규칙은 users 단위 테스트).
    for email in ["wait@e2e.test", "no@e2e.test"] {
        s.db().execute("INSERT INTO users (email, name, role, active) VALUES (?1, '대기', 'pending', 0)", [email]).unwrap();
    }
    let wait = s.login("wait@e2e.test");
    assert_eq!(s.get("/upload", Some(&wait)).await.location(), "/login", "승인 전에는 못 들어온다");
    assert!(s.get("/", Some(&admin)).await.body.contains("구성원<span class=\"count\">2</span>"));
    let page = s.get("/admin/users", Some(&admin)).await.body;
    assert!(page.contains("승인 대기") && page.contains("value=\"approve\""));

    let approve = [("email", "wait@e2e.test"), ("role", "approve")];
    assert_eq!(s.post("/admin/users", Some(&owner), &approve).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post("/admin/users", Some(&admin), &approve).await.location(), "/admin/users");
    assert_eq!(s.get("/upload", Some(&wait)).await.status, StatusCode::OK);
    assert_eq!(s.post("/admin/users", Some(&admin), &approve).await.status, StatusCode::BAD_REQUEST);

    assert_eq!(s.post("/admin/users", Some(&admin), &[("email", "no@e2e.test"), ("role", "off")]).await.location(), "/admin/users");
    assert_eq!(s.get("/upload", Some(&s.login("no@e2e.test"))).await.location(), "/login");
    assert!(!s.get("/", Some(&admin)).await.body.contains("구성원<span"), "대기가 없으면 숫자를 안 보인다");
}

// ---------- R3 댓글 ----------

#[tokio::test]
async fn r3_댓글_쓰기와_지우기_규칙() {
    let s = Server::start().await;
    let (owner, other, admin) = (s.login(OWNER), s.login(OTHER), s.login(ADMIN));
    let id = s.upload(&owner, "댓글 문서", "", "<p>x</p>").await;
    let path = format!("/d/{id}/comments");

    assert_eq!(s.post(&path, Some(&other), &[("body", "<script>alert(1)</script>\n둘째 줄")]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(s.post(&path, Some(&owner), &[("body", "올린이 댓글")]).await.status, StatusCode::SEE_OTHER);
    let page = s.get(&path, Some(&owner)).await.body;
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !page.contains("<script>alert"), "이스케이프");
    assert!(page.find("&lt;script").unwrap() < page.find("올린이 댓글").unwrap(), "오래된 것부터");

    assert_eq!(s.post(&path, Some(&owner), &[("body", "   ")]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(s.post(&path, Some(&owner), &[("body", &"가".repeat(2001))]).await.status, StatusCode::BAD_REQUEST);

    let ids: Vec<String> = page
        .split(&format!("action=\"/d/{id}/comments/"))
        .skip(1)
        .map(|s| s.split_once('/').unwrap().0.to_owned())
        .collect();
    // 올린이 화면에는 본인 댓글 삭제 단추만 있다.
    assert_eq!(ids.len(), 1);
    let (others_comment, owners_comment): (i64, i64) = s
        .db()
        .query_row(
            "SELECT (SELECT id FROM comments WHERE by_email = ?1), (SELECT id FROM comments WHERE by_email = ?2)",
            [OTHER, OWNER],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(ids[0], owners_comment.to_string());

    // 문서를 올린 사람이라도 남의 댓글은 못 지운다. 쓴 사람과 관리자만.
    let del = |cid: i64| format!("/d/{id}/comments/{cid}/delete");
    assert_eq!(s.post(&del(others_comment), Some(&owner), &[]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post(&del(owners_comment), Some(&owner), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(s.post(&del(others_comment), Some(&admin), &[]).await.status, StatusCode::SEE_OTHER);
    let page = s.get(&path, Some(&other)).await.body;
    assert!(!page.contains("올린이 댓글") && !page.contains("alert(1)"));
    let kept: i64 = s.db().query_row("SELECT COUNT(*) FROM comments WHERE deleted_at IS NOT NULL", [], |r| r.get(0)).unwrap();
    assert_eq!(kept, 2, "지운 댓글은 숨기고 기록은 남긴다");

    // 숨긴 문서의 댓글 화면은 없다.
    s.post(&format!("/d/{id}/delete"), Some(&owner), &[]).await;
    assert_eq!(s.get(&path, Some(&owner)).await.status, StatusCode::NOT_FOUND);
}

// ---------- 대시보드 ----------

#[tokio::test]
async fn 대시보드는_요약_숫자와_많이_본_문서와_최근_댓글을_보여준다() {
    let s = Server::start().await;
    let (owner, other) = (s.login(OWNER), s.login(OTHER));

    let empty = s.get("/", Some(&owner)).await.body;
    assert!(empty.contains("아직 올라온 문서가 없습니다") && empty.contains("href=\"/upload\""), "빈 화면은 올리기로 안내");
    assert!(empty.contains("지난 7일 동안 열린 문서가 없습니다") && empty.contains("아직 댓글이 없습니다"));

    let hot = s.upload(&owner, "자주 보는 보고서", "A", "<p>1</p>").await;
    let cold = s.upload(&other, "가끔 보는 메모", "B", "<p>2</p>").await;
    for _ in 0..3 {
        s.get(&format!("/d/{hot}"), Some(&other)).await;
    }
    s.get(&format!("/d/{cold}"), Some(&owner)).await;
    s.post(&format!("/d/{cold}/comments"), Some(&owner), &[("body", "확인했습니다")]).await;

    let r = s.get("/", Some(&owner)).await.body;
    // 요약 숫자 (앞의 숫자만 본다. 열람된 문서는 "/ 전체" 가 붙는다).
    let figure = |label: &str| -> String {
        let after = r.split_once(&format!("<dt>{label}</dt><dd>")).unwrap().1;
        after.chars().take_while(|c| c.is_ascii_digit()).collect()
    };
    assert_eq!(
        (figure("전체 문서"), figure("<span class=\"long\">최근 </span>7일 열람된 문서"), figure("내가 올린 문서")),
        ("2".into(), "2".into(), "1".into())
    );
    assert!(r.contains("<small> / 2</small>") && r.contains("열람 4회") && r.contains("프로젝트 2개"));
    assert_eq!(r.matches("<span class=\"on").count(), 1, "오늘 칸에만 하루별 막대");
    assert!(r.contains("<span class=\"on today\" style=\"height:100%\""));

    let panel = r.split_once("많이 본 문서<small>최근 7일</small></h2>").unwrap().1;
    let (first, second) = (panel.find("자주 보는 보고서").unwrap(), panel.find("가끔 보는 메모").unwrap());
    assert!(first < second && panel.contains("<span class=\"n\">3회</span>"), "열람 많은 순");
    let comments = r.split_once("최근 댓글<small>전체 1개</small></h2>").unwrap().1;
    assert!(comments.contains(&format!("href=\"/d/{cold}/comments\">가끔 보는 메모</a>")) && comments.contains("확인했습니다"));

    // 문서 줄마다 7일 열람 수(막대와 숫자)와 댓글 수.
    let row = |id: &str| r.split(&format!("href=\"/d/{id}\" title=")).nth(1).unwrap().split("</tr>").next().unwrap().to_owned();
    let (h, c) = (row(&hot), row(&cold));
    assert!(h.contains("width:100%\"></i></span>3</td><td class=\"num c zero\" data-label=\"댓글\">0</td>"), "{h}");
    assert!(c.contains("width:33%\"></i></span>1</td><td class=\"num c\" data-label=\"댓글\">1</td>"), "{c}");
    // 휴대폰에서는 줄마다 접힌 작업 메뉴를 쓴다. 남의 문서에는 삭제가 없다.
    assert!(h.contains("<details class=\"rowmenu\">") && h.contains("삭제…") && !c.contains("삭제…"));

    // 내 문서만 보기, 정렬.
    assert!(r.contains("href=\"/?mine=1\">내 문서만 보기</a>"));
    let mine = s.get("/?mine=1", Some(&owner)).await.body;
    assert_eq!(listed_titles(&mine), ["자주 보는 보고서"]);
    assert!(mine.contains("모든 문서 보기") && mine.contains("모든 프로젝트, 내 문서"));
    assert_eq!(listed_titles(&s.get("/?sort=views", Some(&owner)).await.body), ["자주 보는 보고서", "가끔 보는 메모"]);
    assert_eq!(listed_titles(&s.get("/?sort=comments", Some(&owner)).await.body), ["가끔 보는 메모", "자주 보는 보고서"]);
    let by_title = s.get("/?sort=title", Some(&owner)).await.body;
    assert_eq!(listed_titles(&by_title), ["가끔 보는 메모", "자주 보는 보고서"]);
    assert!(by_title.contains("<option value=\"title\" selected>제목 순</option>") && by_title.contains("<th aria-sort=\"ascending\"><a class=\"sort-link\" href=\"/?sort=title\">제목 ↑</a></th>"));
    assert!(r.contains("<a class=\"sort-link\" href=\"/?sort=views\">7일 열람</a>"), "머리글을 눌러 정렬");

    // 숨긴 문서는 숫자와 패널에서 빠진다.
    s.post(&format!("/d/{hot}/delete"), Some(&owner), &[]).await;
    let r = s.get("/", Some(&owner)).await.body;
    assert!(r.contains("<dt>전체 문서</dt><dd>1<span class=\"sub\">") && !r.contains("자주 보는 보고서"));

    // 메뉴 띠는 지금 화면과 문서 수를 표시하고, 관리 메뉴(숨긴 문서 수)는 관리자에게만 보인다.
    assert!(r.contains("<a href=\"/\" aria-current=\"page\">문서<span class=\"count\">1</span></a>"));
    assert!(s.get("/upload", Some(&owner)).await.body.contains("<a href=\"/upload\" aria-current=\"page\">올리기</a>"));
    let admin = s.get("/", Some(&s.login(ADMIN))).await.body;
    assert!(!r.contains("연결 관리") && admin.contains("연결 관리") && admin.contains("숨긴 문서<span class=\"count\">1</span>"));
}

#[tokio::test]
async fn 올리기_오류가_나도_입력한_제목과_프로젝트는_남는다() {
    let s = Server::start().await;
    let r = s
        .multipart("/upload", Some(&s.login(OWNER)), None, &[("title", "분기 보고"), ("project", "재무")], Some(("a.txt", b"x")))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("role=\"alert\"") && r.body.contains(".html, .md, .svg, .mmd, .jsx 파일만"));
    assert!(r.body.contains("value=\"분기 보고\"") && r.body.contains("value=\"재무\""));
}

// ---------- 위조 요청 차단 ----------

#[tokio::test]
async fn 다른_출처나_격리된_문서에서_온_post_는_거절한다() {
    let s = Server::start().await;
    let me = s.login(OWNER);
    let id = s.upload(&me, "지킬 문서", "", "<p>x</p>").await;
    // 격리된 문서(Origin: null), 다른 사이트, Origin 없음 모두 거절. 쿠키가 실려 와도 소용없다.
    for origin in [Some("null"), Some("https://evil.example"), None] {
        for path in ["/tokens".to_owned(), format!("/d/{id}/delete"), "/logout".to_owned(), format!("/d/{id}/comments")] {
            let mut req = s
                .http
                .post(format!("{}{path}", s.base))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body("body=%EC%9C%84%EC%A1%B0");
            if let Some(o) = origin {
                req = req.header(header::ORIGIN, o);
            }
            let r = s.send(req, Some(&me)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin:?} {path}");
            assert!(r.headers.get(header::SET_COOKIE).is_none(), "거절할 때 로그아웃시키지 않는다");
        }
    }
    let tokens: i64 = s.db().query_row("SELECT COUNT(*) FROM api_tokens", [], |r| r.get(0)).unwrap();
    let comments: i64 = s.db().query_row("SELECT COUNT(*) FROM comments", [], |r| r.get(0)).unwrap();
    assert_eq!((tokens, comments), (0, 0), "아무것도 바뀌지 않았다");
    assert_eq!(s.get(&format!("/d/{id}"), Some(&me)).await.status, StatusCode::OK, "문서는 그대로");
    // 같은 사이트 화면에서 보낸 요청은 된다. 토큰 API(Origin 없음, 쿠키 없음)도 된다.
    assert_eq!(s.post("/tokens", Some(&me), &[]).await.status, StatusCode::OK);
    let token = issue_token(&s, &me).await;
    let r = s.multipart("/api/upload", None, Some(&token), &[("title", "도구")], Some(("a.html", b"<p>t</p>"))).await;
    assert_eq!(r.status, StatusCode::CREATED);
}

// ---------- 원격 MCP 와 OAuth ----------

/// JSON 을 보낸다. 도구(Claude)처럼 Origin 은 붙이지 않는다.
async fn send_json(s: &Server, path: &str, bearer: Option<&str>, body: serde_json::Value) -> Res {
    let mut req = s.http.post(format!("{}{path}", s.base)).header(header::CONTENT_TYPE, "application/json").body(body.to_string());
    if let Some(t) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    s.send(req, None).await
}

/// 토큰 교환. 서버끼리 부르는 요청이라 Origin 이 없다.
async fn exchange(s: &Server, fields: &[(&str, &str)]) -> Res {
    let body: String = form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
    let req = s.http.post(format!("{}/oauth/token", s.base)).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(body);
    s.send(req, None).await
}

fn rpc(id: i64, method: &str, params: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn query_param(location: &str, key: &str) -> Option<String> {
    openidconnect::url::Url::parse(location).unwrap().query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn 원격_mcp_는_oauth_로_연결해_올린다() {
    use openidconnect::{PkceCodeChallenge, PkceCodeVerifier};
    let s = Server::start().await;
    let json = |r: &Res| serde_json::from_str::<serde_json::Value>(&r.body).unwrap_or_else(|_| panic!("JSON 아님: {}", r.body));

    // 메타데이터로 로그인 위치를 알린다.
    let meta = json(&s.get("/.well-known/oauth-authorization-server", None).await);
    assert_eq!(meta["token_endpoint"], format!("{}/oauth/token", s.base));
    assert_eq!(meta["code_challenge_methods_supported"][0], "S256");
    assert_eq!(json(&s.get("/.well-known/oauth-protected-resource", None).await)["resource"], format!("{}/mcp", s.base));

    // 토큰 없이 부르면 401 과 함께 메타데이터 위치를 알려 준다.
    let init = rpc(1, "initialize", serde_json::json!({ "protocolVersion": "2025-06-18" }));
    let r = send_json(&s, "/mcp", None, init.clone()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers[header::WWW_AUTHENTICATE].to_str().unwrap().contains("/.well-known/oauth-protected-resource"));
    assert_eq!(send_json(&s, "/mcp", Some("hho_wrong"), init.clone()).await.status, StatusCode::UNAUTHORIZED);

    // 등록: 돌아갈 주소는 claude.ai 콜백과 이 컴퓨터만 받는다.
    let cb = "https://claude.ai/api/mcp/auth_callback";
    let evil = send_json(&s, "/oauth/register", None, serde_json::json!({ "redirect_uris": ["https://evil.com/cb"] })).await;
    assert_eq!(evil.status, StatusCode::BAD_REQUEST);
    let reg = send_json(&s, "/oauth/register", None, serde_json::json!({ "redirect_uris": [cb], "client_name": "Claude" })).await;
    assert_eq!(reg.status, StatusCode::CREATED, "{}", reg.body);
    let cid = json(&reg)["client_id"].as_str().unwrap().to_owned();

    let verifier = "v".repeat(50);
    let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone())).as_str().to_owned();
    let authorize = format!(
        "/oauth/authorize?response_type=code&client_id={cid}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz",
        enc(cb)
    );

    // 로그인 전이면 로그인으로 보내고, 로그인 뒤 승인 화면으로 돌아온다.
    let r = s.get(&authorize, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/login?next=/oauth/authorize?") && r.location().contains("%26state=xyz"), "{}", r.location());

    // 허용되지 않은 돌아갈 주소면 그리로 보내지 않고 멈춘다.
    let me = s.login(OWNER);
    let r = s.get(&authorize.replace(&enc(cb), &enc("https://evil.com/cb")), Some(&me)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.location(), "");

    // 승인 화면: 누가 어떤 계정으로 올리는지 보이고, 다른 사이트가 겹쳐 띄우지 못한다.
    let r = s.get(&authorize, Some(&me)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Claude (claude.ai)") && r.body.contains(OWNER), "{}", r.body);
    assert_eq!(r.headers[header::X_FRAME_OPTIONS], "DENY");

    let decide = |d: &'static str| {
        let (cid, challenge) = (cid.clone(), challenge.clone());
        let s = &s;
        let me = me.clone();
        async move {
            s.post("/oauth/authorize", Some(&me), &[("client_id", &cid), ("redirect_uri", cb), ("code_challenge", &challenge), ("state", "xyz"), ("decision", d), ("confirm", "yes")])
                .await
        }
    };
    // 확인란 없이 누른 허용은 받지 않는다 (남이 띄운 창에서 엉겁결에 누른 클릭).
    let r = s
        .post("/oauth/authorize", Some(&me), &[("client_id", &cid), ("redirect_uri", cb), ("code_challenge", &challenge), ("state", "xyz"), ("decision", "allow")])
        .await;
    assert_eq!((r.status, r.location()), (StatusCode::BAD_REQUEST, ""));
    let r = decide("deny").await;
    assert_eq!(r.location(), format!("{cb}?error=access_denied&state=xyz"));

    // 허용하면 코드를 주고, PKCE 가 맞아야 토큰으로 바꿔 준다. 코드는 한 번만 쓴다.
    let code = query_param(decide("allow").await.location(), "code").unwrap();
    let ok = [("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", cb), ("client_id", &cid), ("code_verifier", &verifier)];
    let r = exchange(&s, &ok).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let token = json(&r)["access_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("hho_"));
    assert_eq!(json(&exchange(&s, &ok).await)["error"], "invalid_grant", "같은 코드를 두 번 쓸 수 없다");
    let code2 = query_param(decide("allow").await.location(), "code").unwrap();
    let wrong = [("grant_type", "authorization_code"), ("code", &code2), ("redirect_uri", cb), ("client_id", &cid), ("code_verifier", &"w".repeat(50))];
    assert_eq!(json(&exchange(&s, &wrong).await)["error"], "invalid_grant", "PKCE 가 틀리면 못 바꾼다");

    // MCP: 초기화, 알림, 도구 목록, 올리기.
    let r = send_json(&s, "/mcp", Some(&token), init).await;
    assert_eq!(json(&r)["result"]["protocolVersion"], "2025-06-18");
    // "조사해줘" 가 설문으로 이어지게 서버 안내와 도구 설명에 적고, 올리기 전에 확인받게 한다. Claude Code 는 2048자에서 자른다.
    let guide = json(&r)["result"]["instructions"].as_str().unwrap().to_owned();
    assert!(guide.contains("조사해줘") && guide.contains("확인") && guide.contains("익명이 아니라") && guide.chars().count() <= 2048, "{guide}");
    let r = send_json(&s, "/mcp", Some(&token), serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let tools = json(&send_json(&s, "/mcp", Some(&token), rpc(2, "tools/list", serde_json::json!({}))).await);
    assert_eq!(tools["result"]["tools"][0]["name"], "upload_html");
    let about = tools["result"]["tools"][0]["description"].as_str().unwrap();
    assert!(about.contains("조사해줘") && about.contains("확인받") && about.chars().count() <= 2048, "{about}");
    let call = |args: serde_json::Value| rpc(3, "tools/call", serde_json::json!({ "name": "upload_html", "arguments": args }));
    let r = json(&send_json(&s, "/mcp", Some(&token), call(serde_json::json!({ "title": "회고", "content": "# 회고\n\n잘한 점", "format": "md", "project": "운영" }))).await);
    assert_eq!(r["result"]["isError"], false, "{r}");
    let url = r["result"]["content"][0]["text"].as_str().unwrap();
    let id = url.strip_prefix(&format!("{}/d/", s.base)).expect("문서 링크를 돌려준다");
    let who: String = s.db().query_row("SELECT uploader_email FROM documents WHERE id = ?1", [id], |r| r.get(0)).unwrap();
    assert_eq!(who, OWNER, "승인한 사람 이름으로 올라간다");
    assert!(original(&s.get(&format!("/d/{id}/raw"), Some(&me)).await.body).contains("<h1>회고</h1>"));
    let bad = json(&send_json(&s, "/mcp", Some(&token), call(serde_json::json!({ "title": "x", "content": "x", "format": "pdf" }))).await);
    assert_eq!(bad["result"]["isError"], true);

    // 직원 토큰(hh_)으로도 붙는다.
    let staff = issue_token(&s, &me).await;
    assert_eq!(json(&send_json(&s, "/mcp", Some(&staff), rpc(4, "ping", serde_json::json!({}))).await)["result"], serde_json::json!({}));

    // AI 연결 화면에 연결이 보이고, 끊으면 그 토큰은 더 못 쓴다. 직원 토큰은 그대로다.
    assert!(s.get("/tokens", Some(&me)).await.body.contains("Claude (claude.ai)"));
    assert_eq!(s.post("/tokens/connections/revoke", Some(&me), &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(send_json(&s, "/mcp", Some(&token), rpc(5, "ping", serde_json::json!({}))).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(send_json(&s, "/mcp", Some(&staff), rpc(6, "ping", serde_json::json!({}))).await.status, StatusCode::OK);
    assert_eq!(s.get("/mcp", None).await.status, StatusCode::METHOD_NOT_ALLOWED);
    let batch = send_json(&s, "/mcp", Some(&staff), serde_json::json!([rpc(7, "ping", serde_json::json!({}))])).await;
    assert_eq!(json(&batch)["error"]["code"], -32600, "배치는 오류로 답한다");
}

// ---------- 설문 ----------

/// 앱 틀이 확인을 받은 뒤 보내듯, 같은 사이트 Origin 과 로그인 쿠키로 JSON 을 낸다.
async fn submit_answers(s: &Server, doc: &str, cookie: Option<&str>, origin: &str, answers: serde_json::Value) -> Res {
    let req = s
        .http
        .post(format!("{}/d/{doc}/responses", s.base))
        .header(header::ORIGIN, origin)
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "answers": answers }).to_string());
    s.send(req, cookie).await
}

#[tokio::test]
async fn 설문_응답은_확인을_거쳐_직원_이름으로_모이고_올린_사람만_본다() {
    use serde_json::json;
    let s = Server::start().await;
    let (owner, other, admin) = (s.login(OWNER), s.login(OTHER), s.login(ADMIN));
    let html = "<!doctype html><form>만족도 조사</form>";
    let id = s.upload(&owner, "만족도 조사", "운영", html).await;
    let id2 = s.upload(&owner, "다른 문서", "", "<p>x</p>").await;
    let base = s.base.clone();

    // 문서에는 틀에 묻는 제출 함수만 들어가고(이름·열쇠 없음), 원본은 그대로다. 틀에는 확인 창이 있다.
    let raw = s.get(&format!("/d/{id}/raw"), Some(&other)).await.body;
    assert!(raw.contains("window.htmlhub=") && raw.contains("postMessage") && !raw.contains(OTHER));
    assert_eq!(original(&raw), html);
    let frame = s.get(&format!("/d/{id}"), Some(&other)).await.body;
    assert!(frame.contains("설문 응답을 제출할까요?"));

    // 격리된 문서(Origin null)나 로그인 없이 낸 것은 받지 않는다.
    assert_eq!(submit_answers(&s, &id, Some(&other), "null", json!({ "a": 1 })).await.status, StatusCode::FORBIDDEN);
    assert_eq!(submit_answers(&s, &id, None, &base, json!({ "a": 1 })).await.status, StatusCode::UNAUTHORIZED);

    // 낸다. 다시 내면 덮어쓴다.
    let r = submit_answers(&s, &id, Some(&other), &base, json!({ "만족도": 5, "의견": "=좋아요", "고른 것": ["A", "B"] })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = submit_answers(&s, &id, Some(&other), &base, json!({ "만족도": 4, "의견": "=좋아요", "고른 것": ["A", "B"] })).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(submit_answers(&s, &id, Some(&other), &base, json!([1])).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(submit_answers(&s, &id, Some(&other), &base, json!({ "x": "a".repeat(70_000) })).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(submit_answers(&s, &id, Some(&admin), &base, json!({ "만족도": 3, "추가 질문": "네" })).await.status, StatusCode::OK);

    // 결과는 올린 사람과 관리자만 본다.
    assert_eq!(s.get(&format!("/d/{id}/responses"), Some(&other)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.get(&format!("/d/{id}/responses/csv"), Some(&other)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.get(&format!("/d/{id}/responses"), Some(&admin)).await.status, StatusCode::OK);
    let page = s.get(&format!("/d/{id}/responses"), Some(&owner)).await.body;
    let other_name: String = s.db().query_row("SELECT name FROM users WHERE email = ?1", [OTHER], |r| r.get(0)).unwrap();
    assert!(page.contains("응답 2명") && page.contains(&other_name) && page.contains("A, B"), "{page}");
    let cols: Vec<_> = ["만족도", "의견", "고른 것", "추가 질문"].iter().map(|c| page.find(&format!(">{c}</th>")).unwrap()).collect();
    assert!(cols.windows(2).all(|w| w[0] < w[1]), "질문은 처음 나온 순서대로");
    assert!(page.contains("<td>4</td>") && !page.contains("<td>5</td>"), "다시 낸 답으로 덮어쓴다");

    // 응답이 있는 문서에만 응답 탭이 생기고, 틀의 위 줄에는 올린 사람에게만 보인다.
    assert!(s.get(&format!("/d/{id}/history"), Some(&owner)).await.body.contains(&format!("/d/{id}/responses")));
    assert!(!s.get(&format!("/d/{id2}/history"), Some(&owner)).await.body.contains("/responses"));
    assert!(s.get(&format!("/d/{id}"), Some(&owner)).await.body.contains(&format!("/d/{id}/responses")));
    assert!(!s.get(&format!("/d/{id}"), Some(&other)).await.body.contains(&format!("/d/{id}/responses")));

    // CSV: 캐시 금지, 엑셀용 BOM, 질문 순서, 수식 무력화.
    let r = s.get(&format!("/d/{id}/responses/csv"), Some(&owner)).await;
    assert_eq!(r.headers[header::CACHE_CONTROL], "private, no-store", "Cloudflare 가 CSV 를 캐시하지 않게");
    assert!(r.body.starts_with("\u{feff}\"이름\",\"이메일\",\"제출 시각\",\"만족도\",\"의견\",\"고른 것\",\"추가 질문\"\r\n"), "{}", r.body);
    assert!(r.body.contains("\"'=좋아요\"") && r.body.contains(OTHER), "{}", r.body);
}

// ---------- 고치기와 한도 ----------

#[tokio::test]
async fn 제목을_고치고_mcp_로_기존_문서를_바꾸며_하루_한도를_지킨다() {
    use serde_json::json;
    let s = Server::start().await;
    let (owner, other) = (s.login(OWNER), s.login(OTHER));
    let id = s.upload(&owner, "초안", "기획", "<p>v1</p>").await;

    // 제목·프로젝트 고치기: 올린 사람만, 규칙대로.
    assert_eq!(s.post(&format!("/d/{id}/meta"), Some(&other), &[("title", "남의 것"), ("project", "")]).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.post(&format!("/d/{id}/meta"), Some(&owner), &[("title", " "), ("project", "")]).await.status, StatusCode::BAD_REQUEST);
    let r = s.post(&format!("/d/{id}/meta"), Some(&owner), &[("title", "최종안"), ("project", "")]).await;
    assert_eq!(r.location(), format!("/d/{id}/history"));
    let (title, project): (String, String) = s.db().query_row("SELECT title, project FROM documents WHERE id = ?1", [&id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((title.as_str(), project.as_str()), ("최종안", ""));

    // MCP: 내 문서 찾기 → 링크로 고치기. 남의 문서는 못 고친다.
    let staff = issue_token(&s, &owner).await;
    let call = |name: &str, args: serde_json::Value| rpc(1, "tools/call", json!({ "name": name, "arguments": args }));
    let text = |r: Res| {
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        (v["result"]["isError"].as_bool().unwrap(), v["result"]["content"][0]["text"].as_str().unwrap().to_owned())
    };
    let names: Vec<String> = serde_json::from_str::<serde_json::Value>(&send_json(&s, "/mcp", Some(&staff), rpc(1, "tools/list", json!({}))).await.body).unwrap()["result"]["tools"]
        .as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_owned()).collect();
    assert_eq!(names, ["upload_html", "update_html", "list_documents"]);
    let (err, found) = text(send_json(&s, "/mcp", Some(&staff), call("list_documents", json!({}))).await);
    assert!(!err && found.contains("최종안") && found.contains(&format!("/d/{id}")), "{found}");
    let link = format!("{}/d/{id}/history", s.base);
    let (err, msg) = text(send_json(&s, "/mcp", Some(&staff), call("update_html", json!({ "document": link, "content": "# v2", "format": "md", "title": "최종안 2" }))).await);
    assert!(!err && msg.contains("2번째 버전"), "{msg}");
    assert!(original(&s.get(&format!("/d/{id}/raw"), Some(&owner)).await.body).contains("<h1>v2</h1>"));
    let other_token = issue_token(&s, &other).await;
    let (err, msg) = text(send_json(&s, "/mcp", Some(&other_token), call("update_html", json!({ "document": id, "content": "x" }))).await);
    assert!(err && msg.contains("올린 사람"), "{msg}");
    let (err, _) = text(send_json(&s, "/mcp", Some(&staff), call("update_html", json!({ "document": "없는번호", "content": "x" }))).await);
    assert!(err);

    // 하루 200건을 넘으면 웹·토큰·MCP 모두 막는다.
    let db = s.db();
    for n in 100..300 {
        db.execute("INSERT INTO versions (doc_id, n, file, by_email, by_name, created_at) VALUES (?1, ?2, 'x', ?3, 'x', strftime('%s','now'))", rusqlite::params![id, n, OTHER]).unwrap();
    }
    let r = s.multipart("/upload", Some(&other), None, &[("title", "넘침")], Some(("a.html", b"<p>x</p>"))).await;
    assert!(r.status == StatusCode::BAD_REQUEST && r.body.contains("하루 올리기 한도"), "{}", r.body);
    assert_eq!(s.multipart("/api/upload", None, Some(&other_token), &[("title", "넘침")], Some(("a.html", b"<p>x</p>"))).await.status, StatusCode::TOO_MANY_REQUESTS);
    let (err, msg) = text(send_json(&s, "/mcp", Some(&other_token), call("upload_html", json!({ "title": "넘침", "content": "<p>x</p>" }))).await);
    assert!(err && msg.contains("한도"), "{msg}");
    assert_eq!(s.multipart("/api/upload", None, Some(&staff), &[("title", "나는 괜찮다")], Some(("a.html", b"<p>x</p>"))).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn 관리자는_숨긴_문서를_흔적까지_지운다() {
    let s = Server::start().await;
    let (owner, admin) = (s.login(OWNER), s.login(ADMIN));
    let id = s.upload(&owner, "실수로 올린 고객 명단", "", "<p>민감</p>").await;
    s.multipart(&format!("/d/{id}/replace"), Some(&owner), None, &[], Some(("b.html", b"<p>v2</p>"))).await;
    s.post(&format!("/d/{id}/comments"), Some(&owner), &[("body", "앗")]).await;
    let files: Vec<String> = {
        let db = s.db();
        let mut st = db.prepare("SELECT file FROM versions WHERE doc_id = ?1").unwrap();
        st.query_map([&id], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(files.len(), 2);

    // 숨기기 전에는 못 지우고, 관리자만 지운다.
    assert_eq!(s.post(&format!("/d/{id}/purge"), Some(&admin), &[]).await.status, StatusCode::NOT_FOUND);
    s.post(&format!("/d/{id}/delete"), Some(&owner), &[]).await;
    assert_eq!(s.post(&format!("/d/{id}/purge"), Some(&owner), &[]).await.status, StatusCode::FORBIDDEN);
    assert!(s.get("/admin/hidden", Some(&admin)).await.body.contains(&format!("/d/{id}/purge")));
    let r = s.post(&format!("/d/{id}/purge"), Some(&admin), &[]).await;
    assert_eq!(r.location(), "/admin/hidden");

    // 기록·파일이 모두 없어지고, 지운 파일 이름은 백업 정리용으로 남는다.
    for table in ["documents", "versions", "bodies", "comments"] {
        let col = if table == "documents" { "id" } else { "doc_id" };
        let n: i64 = s.db().query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {col} = ?1"), [&id], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "{table}");
    }
    for f in &files {
        assert!(!s.dir.join("files").join(f).exists(), "{f}");
    }
    let purged = std::fs::read_to_string(s.dir.join("purged.txt")).unwrap();
    assert!(files.iter().all(|f| purged.lines().any(|l| l == f)), "{purged}");
    assert_eq!(s.get(&format!("/d/{id}"), Some(&admin)).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn 관리자_폐기와_계정_끄기는_claude_연결도_막고_되돌리기는_파일이_없으면_현재를_지킨다() {
    use sha2::{Digest, Sha256};
    let s = Server::start().await;
    let (owner, admin) = (s.login(OWNER), s.login(ADMIN));
    let ping = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    // Claude 연결(OAuth) 토큰을 하나 심는다. 서버는 해시만 저장한다.
    let plant = |who: &str, tok: &str| {
        s.db()
            .execute(
                "INSERT INTO oauth_tokens (hash, email, client, created_at, expires_at) VALUES (?1, ?2, 'Claude', strftime('%s','now'), strftime('%s','now') + 3600)",
                rusqlite::params![format!("{:x}", Sha256::digest(tok.as_bytes())), who],
            )
            .unwrap();
    };
    plant(OWNER, "hho_owner");
    let staff = issue_token(&s, &owner).await;
    assert_eq!(send_json(&s, "/mcp", Some("hho_owner"), ping.clone()).await.status, StatusCode::OK);
    let page = s.get("/admin/tokens", Some(&admin)).await.body;
    assert!(page.contains(OWNER) && page.contains("Claude·Codex 연결"), "{page}");

    // 관리자가 끊으면 직원 토큰과 연결이 함께 막힌다.
    assert_eq!(s.post("/admin/tokens/revoke", Some(&admin), &[("email", OWNER)]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(send_json(&s, "/mcp", Some("hho_owner"), ping.clone()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(send_json(&s, "/mcp", Some(&staff), ping.clone()).await.status, StatusCode::UNAUTHORIZED);

    // 명단에서 꺼진 사람의 연결 토큰은 살아 있어도 못 쓴다.
    plant(OTHER, "hho_other");
    assert_eq!(send_json(&s, "/mcp", Some("hho_other"), ping.clone()).await.status, StatusCode::OK);
    s.db().execute("UPDATE users SET active = 0 WHERE email = ?1", [OTHER]).unwrap();
    assert_eq!(send_json(&s, "/mcp", Some("hho_other"), ping).await.status, StatusCode::UNAUTHORIZED);

    // 되돌릴 버전의 파일이 없으면 실패하되, 새 버전을 만들지 않아 현재 버전은 그대로 열린다.
    let id = s.upload(&owner, "되돌리기", "", "<p>v1</p>").await;
    s.multipart(&format!("/d/{id}/replace"), Some(&owner), None, &[], Some(("b.html", b"<p>v2</p>"))).await;
    std::fs::remove_file(s.dir.join("files").join(format!("{id}.html"))).unwrap();
    assert_eq!(s.post(&format!("/d/{id}/restore/1"), Some(&owner), &[]).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    let n: i64 = s.db().query_row("SELECT COUNT(*) FROM versions WHERE doc_id = ?1", [&id], |r| r.get(0)).unwrap();
    assert_eq!(n, 2);
    assert_eq!(original(&s.get(&format!("/d/{id}/raw"), Some(&owner)).await.body), "<p>v2</p>");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn 동시에_올려도_하루_한도를_넘지_않는다() {
    let s = Server::start().await;
    let owner = s.login(OWNER);
    let id = s.upload(&owner, "한도", "", "<p>x</p>").await;
    let token = issue_token(&s, &owner).await;
    // 이미 올린 1건에 198건을 더해 한 자리만 남긴다.
    let db = s.db();
    for n in 100..298 {
        db.execute("INSERT INTO versions (doc_id, n, file, by_email, by_name, created_at) VALUES (?1, ?2, 'x', ?3, 'x', strftime('%s','now'))", rusqlite::params![id, n, OWNER]).unwrap();
    }
    // 파일이 클수록 저장이 오래 걸려, 세는 것과 저장이 따로면 여러 건이 함께 통과한다.
    let file = format!("<p>{}</p>", "x".repeat(4 * 1024 * 1024));
    let body = format!("--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n동시\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.html\"\r\n\r\n{file}\r\n--b--\r\n");
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let req = s
                .http
                .post(format!("{}/api/upload", s.base))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
                .body(body.clone());
            tokio::spawn(async move { req.send().await.unwrap().status() })
        })
        .collect();
    let mut created = 0;
    for t in tasks {
        if t.await.unwrap() == StatusCode::CREATED {
            created += 1;
        }
    }
    assert_eq!(created, 1, "남은 한 자리만 통과해야 한다");
}

#[tokio::test]
async fn ai_연결_화면에서_도구별로_안내하고_연결을_하나씩_끊는다() {
    use sha2::{Digest, Sha256};
    let s = Server::start().await;
    let (me, other) = (s.login(OWNER), s.login(OTHER));
    let ping = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

    // 처음: 도구 셋의 연결 방법과 이 사이트의 MCP 주소가 보이고, 연결은 없다.
    let page = s.get("/tokens", Some(&me)).await.body;
    for want in ["AI 연결", "claude.ai · Claude 앱", "Claude Code", "Codex", "아직 연결한 도구가 없습니다", "액세스 키 발급"] {
        assert!(page.contains(want), "{want}");
    }
    assert!(page.contains(&format!("claude mcp add --transport http survey {}/mcp", s.base)));
    assert!(!page.contains("hh_") && !page.contains("모두 끊기"));

    let plant = |tok: &str, client: &str| {
        s.db()
            .execute(
                "INSERT INTO oauth_tokens (hash, email, client, created_at, expires_at) VALUES (?1, ?2, ?3, strftime('%s','now'), strftime('%s','now') + 3600)",
                rusqlite::params![format!("{:x}", Sha256::digest(tok.as_bytes())), OWNER, client],
            )
            .unwrap();
        s.db().query_row("SELECT rowid FROM oauth_tokens WHERE client = ?1", [client], |r| r.get::<_, i64>(0)).unwrap().to_string()
    };
    let first = plant("hho_a", "첫째 도구");
    plant("hho_b", "둘째 도구");
    let page = s.get("/tokens", Some(&me)).await.body;
    assert!(page.contains("첫째 도구") && page.contains("둘째 도구") && page.contains("모두 끊기"));
    assert!(!s.get("/tokens", Some(&other)).await.body.contains("첫째 도구"), "남의 연결은 안 보인다");

    // 남의 연결 번호를 보내도 끊기지 않는다.
    s.post("/tokens/connections/revoke", Some(&other), &[("id", &first)]).await;
    assert_eq!(send_json(&s, "/mcp", Some("hho_a"), ping.clone()).await.status, StatusCode::OK);
    // 하나만 끊으면 나머지는 그대로다.
    assert_eq!(s.post("/tokens/connections/revoke", Some(&me), &[("id", &first)]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(send_json(&s, "/mcp", Some("hho_a"), ping.clone()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(send_json(&s, "/mcp", Some("hho_b"), ping).await.status, StatusCode::OK);

    // 발급 화면: 키와 복사할 명령이 한 번 보인다.
    let issued = s.post("/tokens", Some(&me), &[]).await.body;
    assert!(issued.contains("새 액세스 키") && issued.contains("--header") && issued.contains("data-copy"));
}
