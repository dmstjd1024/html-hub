//! 승인 안내 메일. `SMTP_URL`(예: smtps://계정:비밀번호@호스트:465)과 `MAIL_FROM` 이 모두 있을 때만 보낸다.

use anyhow::Result;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::header::ContentType};

async fn send(smtp_url: &str, from: &str, to: &str, base_url: &str) -> Result<()> {
    let mail = Message::builder()
        .from(from.parse()?)
        .to(to.parse()?)
        .subject("html-hub 사용이 승인되었습니다")
        .header(ContentType::TEXT_PLAIN)
        .body(format!("관리자가 사용을 승인했습니다. 아래 주소에서 Google 계정({to})으로 로그인하세요.\n\n{base_url}\n"))?;
    AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)?.build().send(mail).await?;
    Ok(())
}

/// 승인 화면이 메일 서버를 기다리지 않게 뒤에서 보낸다. 실패해도 승인은 그대로다.
pub fn approved(to: String, base_url: String) {
    let (Ok(url), Ok(from)) = (std::env::var("SMTP_URL"), std::env::var("MAIL_FROM")) else {
        log!("승인 메일 안 보냄 (SMTP_URL·MAIL_FROM 없음): {to}");
        return;
    };
    tokio::spawn(async move {
        match send(&url, &from, &to, &base_url).await {
            Ok(()) => log!("승인 메일 보냄: {to}"),
            Err(e) => log!("승인 메일 실패: {to}: {e}"),
        }
    });
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    // 가짜 SMTP 서버가 받은 줄을 모두 돌려준다.
    async fn fake_smtp(listener: tokio::net::TcpListener) -> String {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let (mut got, mut in_data) = (String::new(), false);
        write.write_all(b"220 fake\r\n").await.unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            got += &line;
            got.push('\n');
            let reply: &[u8] = if in_data {
                if line != "." {
                    continue;
                }
                in_data = false;
                b"250 ok\r\n"
            } else if line == "DATA" {
                in_data = true;
                b"354 go\r\n"
            } else if line == "QUIT" {
                write.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                b"250 ok\r\n"
            };
            write.write_all(reply).await.unwrap();
            if !in_data && line == "." {
                break;
            }
        }
        got
    }

    #[tokio::test]
    async fn 승인_메일이_받는_사람에게_간다() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("smtp://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(fake_smtp(listener));
        super::send(&url, "html-hub <no-reply@example.com>", "hong@example.com", "https://hub.example.com").await.unwrap();
        let got = server.await.unwrap();
        assert!(got.contains("RCPT TO:<hong@example.com>"), "{got}");
        assert!(got.contains("Subject: html-hub =?utf-8?"), "{got}");
    }
}
