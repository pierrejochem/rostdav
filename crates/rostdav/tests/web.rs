//! M11a: browser sessions, CSRF, security headers and the Files page (ADR 0006).

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rostdav::config::Config;
use tower::ServiceExt;

const PW: &str = "korrekt-pferd-batterie";
const HOST: &str = "files.test";

struct Env {
    app: Router,
    state: rostdav_app::AppState,
    _dir: tempfile::TempDir,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().join("data");
    let state = rostdav::build_state(&cfg).await.expect("state");
    for n in ["anna", "bob"] {
        state.add_user(n, PW, false).await.expect("user");
    }
    state.add_user("root", PW, true).await.expect("admin");
    Env {
        app: rostdav::http::router_with(
            state.clone(),
            &rostdav::http::HttpOptions::from_config(&cfg),
        ),
        state,
        _dir: dir,
    }
}

struct Res {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Res {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn h(&self, n: &str) -> &str {
        self.headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }
    /// `name=value` of a cookie set by this response.
    fn cookie(&self, name: &str) -> Option<String> {
        self.cookies()
            .into_iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(|c| c.split(';').next().unwrap_or("").to_owned())
    }
}

async fn send(e: &Env, method: &str, uri: &str, headers: &[(&str, &str)], body: Body) -> Res {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let r = e
        .app
        .clone()
        .oneshot(b.body(body).expect("request"))
        .await
        .expect("response");
    let (parts, body) = r.into_parts();
    Res {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.expect("body").to_bytes().to_vec(),
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}",
                percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn origin() -> String {
    format!("http://{HOST}")
}

async fn post_form(e: &Env, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Res {
    let o = origin();
    send(
        e,
        "POST",
        uri,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", cookie),
            ("origin", &o),
        ],
        Body::from(form(fields)),
    )
    .await
}

fn extract_csrf(html: &str) -> String {
    let i = html.find("name=\"csrf\" value=\"").expect("csrf field") + 19;
    html[i..].split('"').next().expect("value").to_owned()
}

/// Signs in and returns the session cookie pair.
async fn login(e: &Env, user: &str) -> String {
    let page = send(e, "GET", "/login", &[], Body::empty()).await;
    assert_eq!(page.status, StatusCode::OK);
    let lc = page.cookie("rostdav_login").expect("login cookie");
    let csrf = extract_csrf(&page.text());
    let r = post_form(
        e,
        "/login",
        &lc,
        &[("csrf", &csrf), ("user", user), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.h("location"), "/files");
    r.cookie("rostdav_session").expect("session cookie")
}

async fn get(e: &Env, uri: &str, cookie: &str) -> Res {
    send(e, "GET", uri, &[("cookie", cookie)], Body::empty()).await
}

async fn page_csrf(e: &Env, cookie: &str) -> String {
    extract_csrf(&get(e, "/files", cookie).await.text())
}

#[tokio::test]
async fn files_page_requires_sign_in() {
    let e = env().await;
    let r = send(&e, "GET", "/files", &[], Body::empty()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/login");
    let r = get(
        &e,
        "/files",
        "rostdav_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = send(&e, "GET", "/", &[], Body::empty()).await;
    assert_eq!(r.h("location"), "/files");
}

#[tokio::test]
async fn sign_in_rules_and_cookie_flags() {
    let e = env().await;
    let page = send(&e, "GET", "/login", &[], Body::empty()).await;
    let lc = page.cookie("rostdav_login").expect("cookie");
    let csrf = extract_csrf(&page.text());

    // wrong password
    let r = post_form(
        &e,
        "/login",
        &lc,
        &[("csrf", &csrf), ("user", "anna"), ("password", "nope")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.cookie("rostdav_session").is_none());
    // forged form value
    let r = post_form(
        &e,
        "/login",
        &lc,
        &[("csrf", "forged"), ("user", "anna"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // form value with a different cookie
    let other = send(&e, "GET", "/login", &[], Body::empty()).await;
    let r = post_form(
        &e,
        "/login",
        &other.cookie("rostdav_login").expect("c"),
        &[("csrf", &csrf), ("user", "anna"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // foreign origin
    let r = send(
        &e,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &lc),
            ("origin", "http://evil.test"),
        ],
        Body::from(form(&[("csrf", &csrf), ("user", "anna"), ("password", PW)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // no origin and no referer
    let r = send(
        &e,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &lc),
        ],
        Body::from(form(&[("csrf", &csrf), ("user", "anna"), ("password", PW)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // success; cookie flags
    let o = origin();
    let r = send(
        &e,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &lc),
            ("origin", &o),
            ("x-forwarded-proto", "https"),
        ],
        Body::from(form(&[("csrf", &csrf), ("user", "anna"), ("password", PW)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let c = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_session="))
        .expect("session");
    for flag in ["HttpOnly", "SameSite=Lax", "Secure", "Path=/"] {
        assert!(c.contains(flag), "{c}");
    }
    assert!(!c.contains("anna"));
}

#[tokio::test]
async fn pages_carry_security_headers_and_no_inline_style() {
    let e = env().await;
    let c = login(&e, "anna").await;
    for r in [
        get(&e, "/files", &c).await,
        send(&e, "GET", "/login", &[], Body::empty()).await,
    ] {
        let csp = r.h("content-security-policy");
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("font-src 'self'"));
        assert!(!csp.contains("unsafe-inline"));
        assert_eq!(r.h("x-frame-options"), "DENY");
        assert_eq!(r.h("x-content-type-options"), "nosniff");
        assert_eq!(r.h("cache-control"), "no-store");
        // `no-referrer` would make browsers send `Origin: null` on form posts
        assert_eq!(r.h("referrer-policy"), "same-origin");
        let html = r.text();
        assert!(!html.contains("<style"), "inline style block");
        assert!(!html.contains(" style="), "inline style attribute");
        assert!(!html.contains("<script>"), "inline script");
    }
    let css = send(&e, "GET", "/static/app.css", &[], Body::empty()).await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.h("content-type").starts_with("text/css"));
    assert_eq!(
        send(&e, "GET", "/static/nope.css", &[], Body::empty())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

fn multipart(parts: &[(&str, Option<&str>, &str)]) -> (String, Vec<u8>) {
    let boundary = "XBOUNDARYX";
    let mut b = String::new();
    for (name, file, content) in parts {
        b.push_str(&format!("--{boundary}\r\n"));
        match file {
            Some(f) => b.push_str(&format!(
                "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: text/plain\r\n\r\n"
            )),
            None => b.push_str(&format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n")),
        }
        b.push_str(content);
        b.push_str("\r\n");
    }
    b.push_str(&format!("--{boundary}--\r\n"));
    (
        format!("multipart/form-data; boundary={boundary}"),
        b.into_bytes(),
    )
}

async fn upload(e: &Env, cookie: &str, parts: &[(&str, Option<&str>, &str)]) -> Res {
    let (ct, body) = multipart(parts);
    let o = origin();
    send(
        e,
        "POST",
        "/action/upload",
        &[("content-type", &ct), ("cookie", cookie), ("origin", &o)],
        Body::from(body),
    )
    .await
}

#[tokio::test]
async fn browse_upload_download_delete() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;

    let r = post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/files");
    // duplicate
    let r = post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    let r = upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("hello.txt"), "hello world"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.h("location"), "/files/Docs");

    let list = get(&e, "/files/Docs", &c).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(list.text().contains("hello.txt"));
    assert!(list.text().contains("11 B"));
    assert!(
        get(&e, "/files", &c)
            .await
            .text()
            .contains("<span>Docs</span>")
    );

    let d = get(&e, "/download/Docs/hello.txt", &c).await;
    assert_eq!(d.status, StatusCode::OK);
    assert_eq!(d.body, b"hello world");
    assert!(d.h("content-disposition").starts_with("attachment"));
    assert_eq!(d.h("content-type"), "application/octet-stream");
    assert_eq!(
        get(&e, "/download/Docs/missing.txt", &c).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&e, "/download/..%2Fx", &c).await.status,
        StatusCode::BAD_REQUEST
    );

    // delete asks first
    let q = get(&e, "/action/delete?path=Docs%2Fhello.txt", &c).await;
    assert_eq!(q.status, StatusCode::OK);
    assert!(q.text().contains("Delete “hello.txt”?"));
    let r = post_form(
        &e,
        "/action/delete",
        &c,
        &[("csrf", &csrf), ("path", "Docs/hello.txt")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/files/Docs");
    assert_eq!(
        get(&e, "/download/Docs/hello.txt", &c).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn csrf_and_origin_are_required_for_every_post() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf_a = page_csrf(&e, &ca).await;
    let csrf_b = page_csrf(&e, &cb).await;
    assert_ne!(csrf_a, csrf_b);
    let o = origin();

    for (uri, fields) in [
        ("/action/mkdir", vec![("dir", ""), ("name", "X")]),
        ("/action/delete", vec![("path", "X")]),
        ("/action/rename", vec![("path", "X"), ("name", "Y")]),
        ("/action/move", vec![("path", "X"), ("dest", "")]),
        ("/logout", vec![]),
    ] {
        // missing, forged and another session's token
        for bad in [None, Some("forged"), Some(csrf_b.as_str())] {
            let mut f = fields.clone();
            if let Some(b) = bad {
                f.push(("csrf", b));
            }
            let r = post_form(&e, uri, &ca, &f).await;
            assert!(
                r.status == StatusCode::FORBIDDEN || r.status == StatusCode::UNPROCESSABLE_ENTITY,
                "{uri} {bad:?} -> {}",
                r.status
            );
        }
        // right token, foreign origin
        let mut f = fields.clone();
        f.push(("csrf", &csrf_a));
        let r = send(
            &e,
            "POST",
            uri,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("cookie", &ca),
                ("origin", "http://evil.test"),
            ],
            Body::from(form(&f)),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri}");
        // right token, no cookie: back to login
        let r = send(
            &e,
            "POST",
            uri,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("origin", &o),
            ],
            Body::from(form(&f)),
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{uri}");
    }
    // nothing was created
    assert!(
        !get(&e, "/files", &ca)
            .await
            .text()
            .contains("<span>X</span>")
    );

    // upload: missing and foreign token
    let r = upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf_b),
            ("dir", None, ""),
            ("file", Some("a.txt"), "x"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = upload(&e, &ca, &[("dir", None, ""), ("file", Some("a.txt"), "x")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&e, "/download/a.txt", &ca).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn users_only_see_their_own_files() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf),
            ("dir", None, ""),
            ("file", Some("secret.txt"), "s"),
        ],
    )
    .await;
    assert_eq!(
        get(&e, "/download/secret.txt", &ca).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&e, "/download/secret.txt", &cb).await.status,
        StatusCode::NOT_FOUND
    );
    assert!(!get(&e, "/files", &cb).await.text().contains("secret.txt"));
}

#[tokio::test]
async fn names_are_escaped_in_html() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let evil = "<img src=x onerror=alert(1)>";
    let r = post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", evil)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let html = get(&e, "/files", &c).await.text();
    assert!(!html.contains(evil));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    // and inside the folder page, in the breadcrumbs
    let uri = format!(
        "/files/{}",
        percent_encoding::utf8_percent_encode(evil, percent_encoding::NON_ALPHANUMERIC)
    );
    let html = get(&e, &uri, &c).await.text();
    assert!(!html.contains(evil));
}

#[tokio::test]
async fn sign_out_ends_the_session_and_cookie_is_not_accepted_elsewhere() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;

    // the browser cookie does not authenticate WebDAV, OCS or the status of other APIs
    for (method, uri) in [
        ("PROPFIND", "/remote.php/dav/files/anna/"),
        ("GET", "/ocs/v2.php/cloud/user?format=json"),
    ] {
        let r = send(
            &e,
            method,
            uri,
            &[("cookie", &c), ("ocs-apirequest", "true")],
            Body::empty(),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
    }

    let r = post_form(&e, "/logout", &c, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/login");
    assert!(
        r.cookies()
            .iter()
            .any(|c| c.starts_with("rostdav_session=;") && c.contains("Max-Age=0"))
    );
    let r = get(&e, "/files", &c).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/login");
}

#[tokio::test]
async fn app_password_does_not_open_a_browser_session() {
    let e = env().await;
    let page = send(&e, "GET", "/login", &[], Body::empty()).await;
    let lc = page.cookie("rostdav_login").expect("cookie");
    let csrf = extract_csrf(&page.text());
    let r = post_form(
        &e,
        "/login",
        &lc,
        &[
            ("csrf", &csrf),
            ("user", "anna"),
            ("password", "x".repeat(72).as_str()),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn trash_page_restore_and_purge() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    for n in ["a.txt", "b.txt"] {
        upload(
            &e,
            &c,
            &[
                ("csrf", None, &csrf),
                ("dir", None, ""),
                ("file", Some(n), "x"),
            ],
        )
        .await;
        let r = post_form(&e, "/action/delete", &c, &[("csrf", &csrf), ("path", n)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let t = get(&e, "/trash", &c).await;
    assert_eq!(t.status, StatusCode::OK);
    let html = t.text();
    assert!(html.contains("a.txt") && html.contains("b.txt"));
    let entry = |name: &str| {
        let i = html
            .find(&format!("name=\"entry\" value=\"{name}.d"))
            .expect("entry")
            + 20;
        html[i..].split('"').next().expect("v").to_owned()
    };

    // restore
    let r = post_form(
        &e,
        "/trash/restore",
        &c,
        &[("csrf", &csrf), ("entry", &entry("a.txt"))],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(get(&e, "/download/a.txt", &c).await.status, StatusCode::OK);

    // permanent delete asks first, needs csrf
    assert!(
        get(&e, "/trash/delete?entry=x", &c)
            .await
            .text()
            .contains("cannot be undone")
    );
    let r = post_form(
        &e,
        "/trash/delete",
        &c,
        &[("csrf", "forged"), ("entry", &entry("b.txt"))],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/trash/delete",
        &c,
        &[("csrf", &csrf), ("entry", &entry("b.txt"))],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        get(&e, "/trash", &c)
            .await
            .text()
            .contains("The trash is empty.")
    );

    // other users have their own trash
    let cb = login(&e, "bob").await;
    assert!(
        get(&e, "/trash", &cb)
            .await
            .text()
            .contains("The trash is empty.")
    );
    let r = post_form(&e, "/trash/empty", &c, &[("csrf", "forged")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn devices_page_create_revoke_and_sessions() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let c2 = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;

    let r = post_form(
        &e,
        "/devices/create",
        &c,
        &[("csrf", "forged"), ("name", "phone")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/devices/create",
        &c,
        &[("csrf", &csrf), ("name", "phone")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let html = r.text();
    assert!(html.contains("shown only once"));
    let i = html.find("<code>").expect("token") + 6;
    let token = html[i..].split('<').next().expect("t").to_owned();
    assert_eq!(token.len(), 72);

    // the token is shown once only, and it works for WebDAV
    let list = get(&e, "/devices", &c).await.text();
    assert!(list.contains("phone") && !list.contains(&token));
    let basic = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(format!("anna:{token}"))
    };
    let dav = |auth: String| {
        let e = &e;
        async move {
            send(
                e,
                "PROPFIND",
                "/remote.php/dav/files/anna/",
                &[("authorization", &auth), ("depth", "0")],
                Body::empty(),
            )
            .await
            .status
        }
    };
    assert_eq!(
        dav(format!("Basic {basic}")).await,
        StatusCode::MULTI_STATUS
    );

    // revoke
    let id = list
        .split("name=\"id\" value=\"")
        .nth(1)
        .expect("id")
        .split('"')
        .next()
        .expect("v")
        .to_owned();
    let r = post_form(&e, "/devices/revoke", &c, &[("csrf", &csrf), ("id", &id)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        dav(format!("Basic {basic}")).await,
        StatusCode::UNAUTHORIZED
    );

    // other browsers
    assert_eq!(get(&e, "/files", &c2).await.status, StatusCode::OK);
    let r = post_form(&e, "/devices/sign-out-others", &c, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(get(&e, "/files", &c2).await.status, StatusCode::SEE_OTHER);
    assert_eq!(get(&e, "/files", &c).await.status, StatusCode::OK);
}

#[tokio::test]
async fn settings_theme_address_and_storage() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, ""),
            ("file", Some("a.txt"), "hello"),
        ],
    )
    .await;

    let s = get(&e, "/settings", &c).await;
    assert_eq!(s.status, StatusCode::OK);
    let html = s.text();
    assert!(html.contains("http://files.test/remote.php/dav/files/anna/"));
    assert!(html.contains("5 B"));
    assert!(!html.contains("data-theme"));

    assert_eq!(
        post_form(
            &e,
            "/settings/theme",
            &c,
            &[("csrf", "forged"), ("theme", "dark")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &e,
            "/settings/theme",
            &c,
            &[("csrf", &csrf), ("theme", "neon")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let r = post_form(
        &e,
        "/settings/theme",
        &c,
        &[("csrf", &csrf), ("theme", "dark")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        get(&e, "/files", &c)
            .await
            .text()
            .contains("data-theme=\"dark\"")
    );

    // the preference is per user
    let cb = login(&e, "bob").await;
    assert!(!get(&e, "/files", &cb).await.text().contains("data-theme"));
}

/// anna shares `Pub` (with `f.txt` and `sub/g.txt`) as a link; returns the token.
async fn make_link(e: &Env, perms: i64, password: Option<&str>) -> String {
    let anna = e
        .state
        .authenticate("anna", PW, "192.0.2.9".parse().expect("ip"))
        .await
        .expect("auth");
    let c = login(e, "anna").await;
    let csrf = page_csrf(e, &c).await;
    post_form(
        e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "Pub")],
    )
    .await;
    post_form(
        e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", "Pub"), ("name", "sub")],
    )
    .await;
    upload(
        e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Pub"),
            ("file", Some("f.txt"), "file one"),
        ],
    )
    .await;
    upload(
        e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Pub/sub"),
            ("file", Some("g.txt"), "file two"),
        ],
    )
    .await;
    let v = e
        .state
        .share_create(
            &anna,
            rostdav_app::ShareCreate {
                path: Some(rostdav_core::LogicalPath::from_url_path("Pub").expect("path")),
                share_type: 3,
                permissions: Some(perms),
                password: password.map(str::to_owned),
                ..Default::default()
            },
        )
        .await
        .expect("share");
    v.share.token.expect("token")
}

#[tokio::test]
async fn public_link_page_lists_and_downloads() {
    let e = env().await;
    let t = make_link(&e, 1, None).await;
    let r = send(&e, "GET", &format!("/s/{t}"), &[], Body::empty()).await;
    assert_eq!(r.status, StatusCode::OK);
    let html = r.text();
    assert!(html.contains("f.txt") && html.contains("sub/"));
    assert!(
        !html.contains("type=\"file\""),
        "read-only link offers no upload"
    );
    assert!(
        r.h("content-security-policy")
            .contains("default-src 'none'")
    );
    let r = send(&e, "GET", &format!("/s/{t}?path=sub"), &[], Body::empty()).await;
    assert!(r.text().contains("g.txt"));
    let d = send(
        &e,
        "GET",
        &format!("/s/{t}/dl?path=sub%2Fg.txt"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(d.status, StatusCode::OK);
    assert_eq!(d.body, b"file two");
    assert!(d.h("content-disposition").starts_with("attachment"));
    // no escape from the shared folder, no sign-in needed elsewhere
    for uri in [
        format!("/s/{t}?path=..%2Fsecret"),
        format!("/s/{t}/dl?path=..%2F..%2Fx"),
        format!("/s/{t}/dl?path=nope"),
    ] {
        let r = send(&e, "GET", &uri, &[], Body::empty()).await;
        assert!(
            r.status == StatusCode::BAD_REQUEST || r.status == StatusCode::NOT_FOUND,
            "{uri} {}",
            r.status
        );
    }
    // unknown and malformed tokens look alike
    for bad in ["aaaaaaaaaaaaaaa", "x", "a%2Fb"] {
        assert_eq!(
            send(&e, "GET", &format!("/s/{bad}"), &[], Body::empty())
                .await
                .status,
            StatusCode::NOT_FOUND
        );
    }
    // the cookie-less visitor cannot reach account pages
    assert_eq!(
        send(&e, "GET", "/files", &[], Body::empty()).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn public_link_password_gate() {
    let e = env().await;
    let t = make_link(&e, 1, Some("open-sesame-please")).await;
    let r = send(&e, "GET", &format!("/s/{t}"), &[], Body::empty()).await;
    assert!(r.text().contains("Password required"));
    assert!(!r.text().contains("f.txt"));
    // downloads without the ticket bounce to the form
    let d = send(
        &e,
        "GET",
        &format!("/s/{t}/dl?path=f.txt"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(d.status, StatusCode::SEE_OTHER);

    let lc = r.cookie("rostdav_login").expect("csrf cookie");
    let csrf = extract_csrf(&r.text());
    let uri = format!("/s/{t}/unlock");
    let bad = post_form(&e, &uri, &lc, &[("csrf", &csrf), ("password", "wrong")]).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert!(bad.cookie("rostdav_link").is_none());
    assert_eq!(
        post_form(
            &e,
            &uri,
            &lc,
            &[("csrf", "forged"), ("password", "open-sesame-please")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let ok = post_form(
        &e,
        &uri,
        &lc,
        &[("csrf", &csrf), ("password", "open-sesame-please")],
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    let c = ok
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_link="))
        .expect("ticket");
    assert!(
        c.contains("HttpOnly") && c.contains(&format!("Path=/s/{t}")),
        "{c}"
    );
    let ticket = c.split(';').next().expect("pair").to_owned();

    let r = send(
        &e,
        "GET",
        &format!("/s/{t}"),
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    assert!(r.text().contains("f.txt"));
    let d = send(
        &e,
        "GET",
        &format!("/s/{t}/dl?path=f.txt"),
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    assert_eq!(d.body, b"file one");

    // a ticket is bound to its link and cannot be forged
    let other = ticket.replace(&t, "AAAAAAAAAAAA");
    let r = send(
        &e,
        "GET",
        &format!("/s/{t}"),
        &[("cookie", &other)],
        Body::empty(),
    )
    .await;
    assert!(r.text().contains("Password required"));
    let forged = format!("rostdav_link={t}_9999999999.deadbeef");
    let r = send(
        &e,
        "GET",
        &format!("/s/{t}"),
        &[("cookie", &forged)],
        Body::empty(),
    )
    .await;
    assert!(r.text().contains("Password required"));
}

#[tokio::test]
async fn public_link_upload_rules() {
    let e = env().await;
    let t = make_link(&e, 5, None).await; // read + create
    let page = send(&e, "GET", &format!("/s/{t}"), &[], Body::empty()).await;
    assert!(page.text().contains("type=\"file\""));
    let lc = page.cookie("rostdav_login").expect("cookie");
    let csrf = extract_csrf(&page.text());
    let (ct, body) = multipart(&[
        ("csrf", None, &csrf),
        ("dir", None, ""),
        ("file", Some("new.txt"), "from visitor"),
    ]);
    let o = origin();
    let up = |body: Vec<u8>, cookie: String, origin: String| {
        let (e, ct, uri) = (&e, ct.clone(), format!("/s/{t}/upload"));
        async move {
            send(
                e,
                "POST",
                &uri,
                &[
                    ("content-type", &ct),
                    ("cookie", &cookie),
                    ("origin", &origin),
                ],
                Body::from(body),
            )
            .await
        }
    };
    assert_eq!(
        up(body.clone(), lc.clone(), "http://evil.test".into())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let (_, forged) = multipart(&[
        ("csrf", None, "forged"),
        ("dir", None, ""),
        ("file", Some("new.txt"), "x"),
    ]);
    assert_eq!(
        up(forged, lc.clone(), o.clone()).await.status,
        StatusCode::FORBIDDEN
    );
    let r = up(body.clone(), lc.clone(), o.clone()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let d = send(
        &e,
        "GET",
        &format!("/s/{t}/dl?path=new.txt"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(d.body, b"from visitor");
    // existing files are never replaced
    let (_, again) = multipart(&[
        ("csrf", None, &csrf),
        ("dir", None, ""),
        ("file", Some("f.txt"), "overwrite!"),
    ]);
    let r = up(again, lc.clone(), o.clone()).await;
    assert_ne!(r.status, StatusCode::SEE_OTHER);
    let d = send(
        &e,
        "GET",
        &format!("/s/{t}/dl?path=f.txt"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(d.body, b"file one");

    // a read-only link refuses uploads
    let ro = {
        let anna = e
            .state
            .authenticate("anna", PW, "192.0.2.9".parse().expect("ip"))
            .await
            .expect("auth");
        let v = e
            .state
            .share_create(
                &anna,
                rostdav_app::ShareCreate {
                    path: Some(rostdav_core::LogicalPath::from_url_path("Pub/sub").expect("p")),
                    share_type: 3,
                    permissions: Some(1),
                    ..Default::default()
                },
            )
            .await
            .expect("share");
        v.share.token.expect("t")
    };
    let uri = format!("/s/{ro}/upload");
    let (_, body) = multipart(&[
        ("csrf", None, &csrf),
        ("dir", None, ""),
        ("file", Some("x.txt"), "x"),
    ]);
    let r = send(
        &e,
        "POST",
        &uri,
        &[("content-type", &ct), ("cookie", &lc), ("origin", &o)],
        Body::from(body),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let d = send(
        &e,
        "GET",
        &format!("/s/{ro}/dl?path=x.txt"),
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(d.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn share_dialog_user_and_link() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    post_form(
        &e,
        "/action/mkdir",
        &ca,
        &[("csrf", &csrf), ("dir", ""), ("name", "Team")],
    )
    .await;
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Team"),
            ("file", Some("n.txt"), "notes"),
        ],
    )
    .await;

    assert!(
        get(&e, "/share?path=Team", &ca)
            .await
            .text()
            .contains("Not shared yet.")
    );
    assert!(
        get(&e, "/files/Team", &ca)
            .await
            .text()
            .contains("/share?path=Team")
    );

    // csrf, unknown user
    let r = post_form(
        &e,
        "/share/user",
        &ca,
        &[
            ("csrf", "forged"),
            ("path", "Team"),
            ("user", "bob"),
            ("perms", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/share/user",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("user", "nobody"),
            ("perms", "1"),
        ],
    )
    .await;
    assert!(r.status.is_client_error(), "{}", r.status);

    let r = post_form(
        &e,
        "/share/user",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("user", "bob"),
            ("perms", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let page = get(&e, "/share?path=Team", &ca).await.text();
    assert!(page.contains("bob") && page.contains("View only"));
    // bob sees a read-only mount and has no Share button for it
    let fb = get(&e, "/files", &cb).await.text();
    assert!(fb.contains("<span>Team</span>"));
    assert!(!fb.contains("/share?path=Team"));
    assert_eq!(
        get(&e, "/download/Team/n.txt", &cb).await.status,
        StatusCode::OK
    );
    let csrf_b = page_csrf(&e, &cb).await;
    let r = upload(
        &e,
        &cb,
        &[
            ("csrf", None, &csrf_b),
            ("dir", None, "Team"),
            ("file", Some("x.txt"), "x"),
        ],
    )
    .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER);
    // bob cannot manage anna's shares
    let r = get(&e, "/share?path=Team", &cb).await;
    assert!(r.status.is_client_error());

    // link with password and expiry
    let r = post_form(
        &e,
        "/share/link",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("perms", "1"),
            ("password", "open-sesame-please"),
            ("expire", "2999-01-01"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let page = get(&e, "/share?path=Team", &ca).await.text();
    assert!(page.contains("(password)") && page.contains("http://files.test/s/"));
    let i = page.find("http://files.test/s/").expect("url") + 20;
    let token = page[i..].split('<').next().expect("t").to_owned();
    assert!(
        send(&e, "GET", &format!("/s/{token}"), &[], Body::empty())
            .await
            .text()
            .contains("Password required")
    );
    // bad expiry date
    let r = post_form(
        &e,
        "/share/link",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("perms", "1"),
            ("password", ""),
            ("expire", "yesterday"),
        ],
    )
    .await;
    assert!(r.status.is_client_error());

    // stop sharing
    let page = get(&e, "/share?path=Team", &ca).await.text();
    let ids: Vec<String> = page
        .split("name=\"id\" value=\"")
        .skip(1)
        .map(|s| s.split('"').next().expect("id").to_owned())
        .collect();
    assert_eq!(ids.len(), 2);
    for id in &ids {
        let r = post_form(
            &e,
            "/share/delete",
            &ca,
            &[("csrf", &csrf), ("path", "Team"), ("id", id)],
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    assert!(
        get(&e, "/share?path=Team", &ca)
            .await
            .text()
            .contains("Not shared yet.")
    );
    assert_eq!(
        get(&e, "/download/Team/n.txt", &cb).await.status,
        StatusCode::NOT_FOUND
    );
    // another user's share id cannot be removed
    let r = post_form(
        &e,
        "/share/delete",
        &cb,
        &[("csrf", &csrf_b), ("path", "Team"), ("id", &ids[0])],
    )
    .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn versions_panel_restore_and_delete() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    for body in ["one", "second!", "third!!!"] {
        upload(
            &e,
            &c,
            &[
                ("csrf", None, &csrf),
                ("dir", None, ""),
                ("file", Some("doc.txt"), body),
            ],
        )
        .await;
        // distinct mtimes: versions are named by the time of the archived content
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
    let page = get(&e, "/versions?path=doc.txt", &c).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains("Current"));
    let times: Vec<String> = html
        .split("name=\"time\" value=\"")
        .skip(1)
        .step_by(2)
        .map(|s| s.split('"').next().expect("t").to_owned())
        .collect();
    assert_eq!(times.len(), 2, "{html}");

    // csrf
    let r = post_form(
        &e,
        "/versions/restore",
        &c,
        &[("csrf", "forged"), ("path", "doc.txt"), ("time", &times[0])],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // restore the oldest version
    let oldest = times
        .iter()
        .min_by_key(|t| t.parse::<i64>().unwrap_or(0))
        .expect("t");
    let r = post_form(
        &e,
        "/versions/restore",
        &c,
        &[("csrf", &csrf), ("path", "doc.txt"), ("time", oldest)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(get(&e, "/download/doc.txt", &c).await.body, b"one");
    // delete an archived version
    let html = get(&e, "/versions?path=doc.txt", &c).await.text();
    let t = html
        .split("name=\"time\" value=\"")
        .nth(1)
        .expect("t")
        .split('"')
        .next()
        .expect("v")
        .to_owned();
    let r = post_form(
        &e,
        "/versions/delete",
        &c,
        &[("csrf", &csrf), ("path", "doc.txt"), ("time", &t)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());

    // others cannot see them; folders have none
    let cb = login(&e, "bob").await;
    assert!(
        get(&e, "/versions?path=doc.txt", &cb)
            .await
            .status
            .is_client_error()
    );
    post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "D")],
    )
    .await;
    assert!(
        get(&e, "/versions?path=D", &c)
            .await
            .status
            .is_client_error()
    );
}

#[tokio::test]
async fn files_filter_and_details() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    for n in ["Report.txt", "photo.jpg"] {
        upload(
            &e,
            &c,
            &[
                ("csrf", None, &csrf),
                ("dir", None, ""),
                ("file", Some(n), "x"),
            ],
        )
        .await;
    }
    let html = get(&e, "/files", &c).await.text();
    assert!(html.contains("Report.txt") && html.contains("photo.jpg"));
    assert!(!html.contains("File ID"), "details only for a selection");
    let html = get(&e, "/files?sel=Report.txt", &c).await.text();
    assert!(html.contains("File ID") && html.contains("ETag") && html.contains("Not shared yet."));
    assert!(html.contains("aria-current=\"true\""));
    assert!(html.contains("/download/Report.txt") && html.contains("/versions?path=Report.txt"));
    let html = get(&e, "/files?q=REPORT", &c).await.text();
    assert!(html.contains("Report.txt") && !html.contains("photo.jpg"));
    let html = get(&e, "/files?q=%3Cscript%3E", &c).await.text();
    assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"));
}

async fn api(
    e: &Env,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: Option<&str>,
    body: Vec<u8>,
) -> Res {
    let o = origin();
    let mut h = vec![
        ("cookie", cookie),
        ("origin", o.as_str()),
        ("content-type", "application/octet-stream"),
    ];
    if let Some(c) = csrf {
        h.push(("x-csrf-token", c));
    }
    send(e, method, uri, &h, Body::from(body)).await
}

#[tokio::test]
async fn large_plain_upload_is_not_cut_at_the_framework_default() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let big = "x".repeat(3 * 1024 * 1024);
    let r = upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, ""),
            ("file", Some("big.bin"), &big),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(get(&e, "/download/big.bin", &c).await.body.len(), big.len());
}

#[tokio::test]
async fn chunked_browser_upload_resume_and_rules() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &c).await;
    let csrf_b = page_csrf(&e, &cb).await;
    let up = "/web/upload/w-abc-11";

    // script is served with the right type, and the page loads it
    let js = send(&e, "GET", "/static/upload.js", &[], Body::empty()).await;
    assert!(js.h("content-type").starts_with("text/javascript"));
    assert!(!js.text().contains("innerHTML"));
    assert!(
        get(&e, "/files", &c)
            .await
            .text()
            .contains("src=\"/static/upload.js\"")
    );

    // unknown transfer
    assert_eq!(get(&e, up, &c).await.status, StatusCode::NOT_FOUND);
    // every write needs the header token and the same origin
    assert_eq!(
        api(&e, "POST", up, &c, None, vec![]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api(&e, "POST", up, &c, Some("forged"), vec![]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        api(&e, "POST", up, &c, Some(&csrf_b), vec![]).await.status,
        StatusCode::FORBIDDEN
    );
    let r = send(
        &e,
        "POST",
        up,
        &[
            ("cookie", &c),
            ("origin", "http://evil.test"),
            ("x-csrf-token", &csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(get(&e, up, &c).await.status, StatusCode::NOT_FOUND);

    assert_eq!(
        api(&e, "POST", up, &c, Some(&csrf), vec![]).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        api(
            &e,
            "PUT",
            &format!("{up}/000000"),
            &c,
            Some(&csrf),
            b"hello ".to_vec()
        )
        .await
        .status,
        StatusCode::OK
    );

    // resume: the server reports what it has
    let l = get(&e, up, &c).await;
    assert_eq!(l.status, StatusCode::OK);
    let j: serde_json::Value = serde_json::from_slice(&l.body).expect("json");
    assert_eq!(j["chunks"][0]["name"], "000000");
    assert_eq!(j["chunks"][0]["size"], 6);
    // another user neither sees nor changes the transfer
    assert_eq!(get(&e, up, &cb).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        api(
            &e,
            "PUT",
            &format!("{up}/000001"),
            &cb,
            Some(&csrf_b),
            b"x".to_vec()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        api(
            &e,
            "PUT",
            &format!("{up}/000001"),
            &c,
            Some(&csrf),
            b"world".to_vec()
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        api(
            &e,
            "PUT",
            &format!("{up}/bad%2Fname"),
            &c,
            Some(&csrf),
            b"x".to_vec()
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // finish: wrong total keeps the session, right total assembles
    let fin = |total: u64, name: &str| {
        serde_json::to_vec(&serde_json::json!({"dir": "", "name": name, "total": total}))
            .expect("json")
    };
    let finish = format!("{up}/finish");
    let jh = |body: Vec<u8>, tok: String| {
        let (e, c, f) = (&e, c.clone(), finish.clone());
        async move {
            send(
                e,
                "POST",
                &f,
                &[
                    ("cookie", &c),
                    ("origin", &origin()),
                    ("x-csrf-token", &tok),
                    ("content-type", "application/json"),
                ],
                Body::from(body),
            )
            .await
        }
    };
    assert_eq!(
        jh(fin(99, "r.txt"), csrf.clone()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        jh(fin(11, "../r.txt"), csrf.clone()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        jh(fin(11, "r.txt"), "forged".into()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        jh(fin(11, "r.txt"), csrf.clone()).await.status,
        StatusCode::OK
    );
    assert_eq!(get(&e, "/download/r.txt", &c).await.body, b"hello world");
    assert_eq!(
        get(&e, up, &c).await.status,
        StatusCode::NOT_FOUND,
        "session removed after assembly"
    );

    // abort
    assert_eq!(
        api(&e, "POST", "/web/upload/w-x-1", &c, Some(&csrf), vec![])
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        api(&e, "DELETE", "/web/upload/w-x-1", &c, Some(&csrf), vec![])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(&e, "/web/upload/w-x-1", &c).await.status,
        StatusCode::NOT_FOUND
    );

    // no session, no API
    let r = send(&e, "GET", up, &[], Body::empty()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn admin_pages_are_for_administrators_only() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf = page_csrf(&e, &ca).await;
    let root = login(&e, "root").await;

    // navigation entry only for admins
    assert!(
        !get(&e, "/files", &ca)
            .await
            .text()
            .contains("Administration")
    );
    assert!(
        get(&e, "/files", &root)
            .await
            .text()
            .contains("Administration")
    );
    assert!(get(&e, "/files", &root).await.text().contains(">Settings<"));

    for uri in [
        "/admin/users",
        "/admin/users/manage?name=bob",
        "/admin/users/delete?name=bob",
        "/admin/events",
        "/admin/status",
        "/admin/server",
        "/admin/security",
    ] {
        assert_eq!(
            get(&e, uri, &ca).await.status,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
        assert_eq!(
            send(&e, "GET", uri, &[], Body::empty()).await.status,
            StatusCode::SEE_OTHER,
            "{uri}"
        );
        assert_eq!(get(&e, uri, &root).await.status, StatusCode::OK, "{uri}");
    }
    // posts: even with a valid token of the normal user
    for (uri, fields) in [
        (
            "/admin/users/create",
            vec![("name", "evil"), ("password", PW), ("admin", "1")],
        ),
        ("/admin/users/role", vec![("name", "anna"), ("admin", "1")]),
        (
            "/admin/users/disabled",
            vec![("name", "bob"), ("disabled", "1")],
        ),
        ("/admin/users/quota", vec![("name", "bob"), ("quota", "1")]),
        (
            "/admin/users/password",
            vec![("name", "bob"), ("password", "hacked-hacked-hacked")],
        ),
        (
            "/admin/users/delete",
            vec![("name", "bob"), ("mode", "delete")],
        ),
        ("/admin/status/check", vec![]),
        ("/admin/security/maintenance", vec![("on", "1")]),
        (
            "/admin/security/unlock",
            vec![("key", "user:bob"), ("kind", "password")],
        ),
    ] {
        let mut f = fields.clone();
        f.push(("csrf", &csrf));
        assert_eq!(
            post_form(&e, uri, &ca, &f).await.status,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
    // nothing changed: bob still signs in with the old password, anna is no admin
    login(&e, "bob").await;
    assert_eq!(
        get(&e, "/admin/users", &ca).await.status,
        StatusCode::FORBIDDEN
    );
    // csrf for admins too
    let r = post_form(
        &e,
        "/admin/users/create",
        &root,
        &[("csrf", "forged"), ("name", "x"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_manages_users() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;

    // create; duplicates and weak passwords are refused
    let r = post_form(
        &e,
        "/admin/users/create",
        &root,
        &[("csrf", &csrf), ("name", "carl"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let list = get(&e, "/admin/users", &root).await.text();
    assert!(list.contains("carl") && list.contains("Active"));
    assert!(
        post_form(
            &e,
            "/admin/users/create",
            &root,
            &[("csrf", &csrf), ("name", "carl"), ("password", PW)]
        )
        .await
        .status
        .is_client_error()
    );
    assert!(
        post_form(
            &e,
            "/admin/users/create",
            &root,
            &[("csrf", &csrf), ("name", "dave"), ("password", "short")]
        )
        .await
        .status
        .is_client_error()
    );
    login(&e, "carl").await;

    // disabling ends the user's open session at once
    let cb = login(&e, "bob").await;
    assert_eq!(get(&e, "/files", &cb).await.status, StatusCode::OK);
    let r = post_form(
        &e,
        "/admin/users/disabled",
        &root,
        &[("csrf", &csrf), ("name", "bob"), ("disabled", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(get(&e, "/files", &cb).await.status, StatusCode::SEE_OTHER);
    assert!(
        get(&e, "/admin/users/manage?name=bob", &root)
            .await
            .text()
            .contains("Allow sign-in again")
    );
    post_form(
        &e,
        "/admin/users/disabled",
        &root,
        &[("csrf", &csrf), ("name", "bob"), ("disabled", "0")],
    )
    .await;
    login(&e, "bob").await;

    // quota
    let r = post_form(
        &e,
        "/admin/users/quota",
        &root,
        &[("csrf", &csrf), ("name", "carl"), ("quota", "1M")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        get(&e, "/admin/users", &root)
            .await
            .text()
            .contains("1.0 MB")
    );
    assert!(
        post_form(
            &e,
            "/admin/users/quota",
            &root,
            &[("csrf", &csrf), ("name", "carl"), ("quota", "lots")]
        )
        .await
        .status
        .is_client_error()
    );
    assert!(
        post_form(
            &e,
            "/admin/users/quota",
            &root,
            &[("csrf", &csrf), ("name", "nobody"), ("quota", "1M")]
        )
        .await
        .status
        .is_client_error()
    );

    // password reset
    let r = post_form(
        &e,
        "/admin/users/password",
        &root,
        &[
            ("csrf", &csrf),
            ("name", "carl"),
            ("password", "brand-new-password-1"),
            ("revoke", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let page = send(&e, "GET", "/login", &[], Body::empty()).await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let ok = post_form(
        &e,
        "/login",
        &lc,
        &[
            ("csrf", &tok),
            ("user", "carl"),
            ("password", "brand-new-password-1"),
        ],
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    let old = post_form(
        &e,
        "/login",
        &lc,
        &[("csrf", &tok), ("user", "carl"), ("password", PW)],
    )
    .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);

    // the last administrator and yourself are protected
    let r = post_form(
        &e,
        "/admin/users/role",
        &root,
        &[("csrf", &csrf), ("name", "root"), ("admin", "0")],
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = post_form(
        &e,
        "/admin/users/delete",
        &root,
        &[("csrf", &csrf), ("name", "root"), ("mode", "delete")],
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = post_form(
        &e,
        "/admin/users/disabled",
        &root,
        &[("csrf", &csrf), ("name", "root"), ("disabled", "1")],
    )
    .await;
    assert!(r.status.is_client_error(), "{}", r.status);
    assert_eq!(get(&e, "/files", &root).await.status, StatusCode::OK);
}

#[tokio::test]
async fn admin_deletes_user_with_transfer() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let ca = login(&e, "anna").await;
    let csrf_a = page_csrf(&e, &ca).await;
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf_a),
            ("dir", None, ""),
            ("file", Some("keep.txt"), "precious"),
        ],
    )
    .await;

    assert!(
        get(&e, "/admin/users/delete?name=anna", &root)
            .await
            .text()
            .contains("Delete “anna”?")
    );
    // transfer needs a receiver
    let r = post_form(
        &e,
        "/admin/users/delete",
        &root,
        &[
            ("csrf", &csrf),
            ("name", "anna"),
            ("mode", "transfer"),
            ("to", ""),
        ],
    )
    .await;
    assert!(r.status.is_client_error());
    let r = post_form(
        &e,
        "/admin/users/delete",
        &root,
        &[
            ("csrf", &csrf),
            ("name", "anna"),
            ("mode", "transfer"),
            ("to", "bob"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(
        get(&e, "/files", &ca).await.status,
        StatusCode::SEE_OTHER,
        "deleted user's session is gone"
    );
    let cb = login(&e, "bob").await;
    assert_eq!(
        get(&e, "/download/anna%20(transferred)/keep.txt", &cb)
            .await
            .body,
        b"precious"
    );
    assert!(
        !get(&e, "/admin/users", &root)
            .await
            .text()
            .contains(">anna<")
    );
}

#[tokio::test]
async fn admin_event_log_status_and_server() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    post_form(
        &e,
        "/admin/users/quota",
        &root,
        &[("csrf", &csrf), ("name", "bob"), ("quota", "2G")],
    )
    .await;

    let ev = get(&e, "/admin/events", &root).await.text();
    assert!(ev.contains("admin.user_quota_set") && ev.contains("root"));
    assert_eq!(
        get(&e, "/admin/events?days=0", &root).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&e, "/admin/events?days=abc", &root).await.status,
        StatusCode::BAD_REQUEST
    );

    let st = get(&e, "/admin/status", &root).await.text();
    assert!(st.contains("Consistency check") && st.contains("Users"));
    let r = post_form(
        &e,
        "/admin/status/check",
        &root,
        &[("csrf", &csrf), ("checksums", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("no problems"), "{}", r.text());
    assert_eq!(
        post_form(&e, "/admin/status/check", &root, &[("csrf", "forged")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let sv = get(&e, "/admin/server", &root).await.text();
    assert!(sv.contains("Versioning") && sv.contains("Trash retention"));
    // user-controlled text in the log is escaped
    post_form(
        &e,
        "/admin/users/create",
        &root,
        &[("csrf", &csrf), ("name", "<b>x</b>"), ("password", PW)],
    )
    .await;
    let ev = get(&e, "/admin/events", &root).await.text();
    assert!(!ev.contains("<b>x</b>"));
}

#[tokio::test]
async fn files_page_matches_the_design_parts() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("pic.png"), "img"),
        ],
    )
    .await;
    upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.md"), "one"),
        ],
    )
    .await;
    upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.md"), "second"),
        ],
    )
    .await;

    let html = get(&e, "/files/Docs", &c).await.text();
    assert!(
        html.contains("3 items") || html.contains("2 items"),
        "{html}"
    );
    assert!(html.contains("tile image") && html.contains("tile doc"));
    assert!(html.contains("Today, "), "friendly dates");
    assert!(
        html.contains("role=\"search\"")
            && html.contains("New folder")
            && html.contains("id=\"upload-form\"")
    );
    assert!(html.contains("id=\"upload-card\"") && html.contains(" hidden"));
    // storage meter in the sidebar: unlimited quota shows usage only
    assert!(html.contains("class=\"storage\"") && html.contains("used"));
    // no selection: the open folder is described
    assert!(html.contains("File ID") && html.contains("Folder"));

    // a selected file: versions with restore, shares, actions
    let html = get(&e, "/files/Docs?sel=a.md", &c).await.text();
    assert!(html.contains("Current version") && html.contains("action=\"/versions/restore\""));
    assert!(html.contains("Download") && html.contains("/share?path=Docs%2Fa.md"));
    // unknown selection falls back to the folder
    assert!(
        get(&e, "/files/Docs?sel=nope", &c)
            .await
            .text()
            .contains("Folder")
    );
    // names in selection and filter are escaped
    let html = get(
        &e,
        "/files/Docs?sel=%3Cimg%20src%3Dx%3E&q=%3Cimg%20src%3Dx%3E",
        &c,
    )
    .await
    .text();
    assert!(!html.contains("<img src=x>"));

    // shared items carry a chip
    let anna = e
        .state
        .authenticate("anna", PW, "192.0.2.9".parse().expect("ip"))
        .await
        .expect("auth");
    e.state
        .share_create(
            &anna,
            rostdav_app::ShareCreate {
                path: Some(rostdav_core::LogicalPath::from_url_path("Docs").expect("p")),
                share_type: 3,
                permissions: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("share");
    assert!(get(&e, "/files", &c).await.text().contains("Shared"));
    assert!(
        get(&e, "/files/Docs", &c)
            .await
            .text()
            .contains("Public link")
    );

    // limited quota: a real meter
    root_set_quota(&e, "anna", 1_000_000).await;
    let html = get(&e, "/files", &c).await.text();
    assert!(html.contains("<progress class=\"meter\""), "{html}");
}

async fn root_set_quota(e: &Env, user: &str, bytes: i64) {
    e.state.set_quota(user, Some(bytes)).await.expect("quota");
}

#[tokio::test]
async fn profile_display_name_and_email() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let s = get(&e, "/settings", &c).await.text();
    assert!(
        s.contains("name=\"display_name\"")
            && s.contains("Username")
            && s.contains("/settings/password")
    );

    assert_eq!(
        post_form(
            &e,
            "/settings/profile",
            &c,
            &[("csrf", "forged"), ("display_name", "X"), ("email", "")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    for bad in ["no-at-sign", "a@b", "a b@c.de", "@c.de"] {
        let r = post_form(
            &e,
            "/settings/profile",
            &c,
            &[("csrf", &csrf), ("display_name", "Anna"), ("email", bad)],
        )
        .await;
        assert!(r.status.is_client_error(), "{bad}");
    }
    let long = "x".repeat(81);
    assert!(
        post_form(
            &e,
            "/settings/profile",
            &c,
            &[("csrf", &csrf), ("display_name", &long), ("email", "")]
        )
        .await
        .status
        .is_client_error()
    );

    let r = post_form(
        &e,
        "/settings/profile",
        &c,
        &[
            ("csrf", &csrf),
            ("display_name", "Anna <b>Admin</b>"),
            ("email", "anna@example.com"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let html = get(&e, "/settings", &c).await.text();
    assert!(html.contains("value=\"anna@example.com\""));
    assert!(html.contains("Anna &lt;b&gt;Admin&lt;/b&gt;") && !html.contains("Anna <b>Admin</b>"));
    // header shows the display name, the user name stays the login
    assert!(
        get(&e, "/files", &c)
            .await
            .text()
            .contains("class=\"who\">Anna &lt;b&gt;")
    );
    // per user
    let cb = login(&e, "bob").await;
    assert!(
        !get(&e, "/settings", &cb)
            .await
            .text()
            .contains("anna@example.com")
    );
}

#[tokio::test]
async fn change_password_rules() {
    let e = env().await;
    let c1 = login(&e, "anna").await;
    let c2 = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c1).await;
    let new = "brand-new-password-42";
    let go = |cur: &str, n: &str, again: &str, tok: &str| {
        let (cur, n, again, tok) = (
            cur.to_owned(),
            n.to_owned(),
            again.to_owned(),
            tok.to_owned(),
        );
        let (e, c1) = (&e, c1.clone());
        async move {
            post_form(
                e,
                "/settings/password",
                &c1,
                &[
                    ("csrf", &tok),
                    ("current", &cur),
                    ("new", &n),
                    ("again", &again),
                ],
            )
            .await
        }
    };
    assert!(
        get(&e, "/settings/password", &c1)
            .await
            .text()
            .contains("Current password")
    );
    assert_eq!(
        go(PW, new, new, "forged").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        go("wrong-current-pw", new, new, &csrf).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        go(PW, new, "different-password", &csrf).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        go(PW, "short", "short", &csrf).await.status,
        StatusCode::BAD_REQUEST
    );
    // nothing changed so far
    assert_eq!(get(&e, "/files", &c2).await.status, StatusCode::OK);

    // an app password does not count as the current password
    let anna = e
        .state
        .authenticate("anna", PW, "192.0.2.9".parse().expect("ip"))
        .await
        .expect("auth");
    let token = e.state.device_create(&anna, "phone").await.expect("device");
    assert_eq!(
        go(&token, new, new, &csrf).await.status,
        StatusCode::UNAUTHORIZED
    );

    let r = go(PW, new, new, &csrf).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(
        get(&e, "/settings/password?done=1", &c1)
            .await
            .text()
            .contains("Password changed")
    );
    // this session stays, the other one ends
    assert_eq!(get(&e, "/files", &c1).await.status, StatusCode::OK);
    assert_eq!(get(&e, "/files", &c2).await.status, StatusCode::SEE_OTHER);
    // the new password signs in, the old one does not, the app password still works
    let page = send(&e, "GET", "/login", &[], Body::empty()).await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    assert_eq!(
        post_form(
            &e,
            "/login",
            &lc,
            &[("csrf", &tok), ("user", "anna"), ("password", new)]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        post_form(
            &e,
            "/login",
            &lc,
            &[("csrf", &tok), ("user", "anna"), ("password", PW)]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        e.state
            .authenticate("anna", &token, "192.0.2.9".parse().expect("ip"))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn data_export_is_a_tar_of_own_files() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    let csrf_b = page_csrf(&e, &cb).await;
    post_form(
        &e,
        "/action/mkdir",
        &ca,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.txt"), "hello export"),
        ],
    )
    .await;
    upload(
        &e,
        &cb,
        &[
            ("csrf", None, &csrf_b),
            ("dir", None, ""),
            ("file", Some("bob.txt"), "bobs data"),
        ],
    )
    .await;

    assert_eq!(
        post_form(&e, "/settings/export", &ca, &[("csrf", "forged")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(&e, "/settings/export", &ca, &[("csrf", &csrf_b)])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &e,
            "GET",
            "/settings/export",
            &[("cookie", &ca)],
            Body::empty()
        )
        .await
        .status,
        StatusCode::METHOD_NOT_ALLOWED
    );

    let r = post_form(&e, "/settings/export", &ca, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.h("content-type"), "application/x-tar");
    assert!(
        r.h("content-disposition")
            .starts_with("attachment; filename=\"rostdav-anna-")
    );
    let body = r.body;
    assert_eq!(body.len() % 512, 0);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("Docs/a.txt") && text.contains("hello export"));
    assert!(!text.contains("bob.txt") && !text.contains("bobs data"));
    assert_eq!(&body[257..262], b"ustar");

    // anonymous: back to sign-in
    let r = send(
        &e,
        "POST",
        "/settings/export",
        &[
            ("origin", &origin()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(form(&[("csrf", &csrf)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn german_interface_is_complete() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;

    // default: English, html lang en
    let html = get(&e, "/settings", &root).await.text();
    assert!(html.contains("<html lang=\"en\"") && html.contains(">Sign out<"));
    assert!(html.contains("<option value=\"auto\" selected>"));

    // invalid values are refused, German is remembered per user
    let r = post_form(
        &e,
        "/settings/profile",
        &root,
        &[
            ("csrf", &csrf),
            ("display_name", ""),
            ("email", ""),
            ("language", "klingon"),
        ],
    )
    .await;
    assert!(r.status.is_client_error());
    let r = post_form(
        &e,
        "/settings/profile",
        &root,
        &[
            ("csrf", &csrf),
            ("display_name", ""),
            ("email", ""),
            ("language", "de"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());

    // some content to render
    post_form(
        &e,
        "/action/mkdir",
        &root,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    upload(
        &e,
        &root,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.txt"), "one"),
        ],
    )
    .await;
    upload(
        &e,
        &root,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.txt"), "two!"),
        ],
    )
    .await;
    let anna = e
        .state
        .authenticate("root", PW, "192.0.2.9".parse().expect("ip"))
        .await
        .expect("auth");
    e.state
        .share_create(
            &anna,
            rostdav_app::ShareCreate {
                path: Some(rostdav_core::LogicalPath::from_url_path("Docs").expect("p")),
                share_type: 3,
                permissions: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("share");
    post_form(
        &e,
        "/action/delete",
        &root,
        &[("csrf", &csrf), ("path", "Docs/a.txt")],
    )
    .await;
    e.state.device_create(&anna, "phone").await.expect("device");

    let pages = [
        "/files",
        "/files/Docs",
        "/files/Docs?sel=a.txt",
        "/files?q=zzz",
        "/trash",
        "/trash/empty",
        "/trash/delete?entry=x",
        "/devices",
        "/settings",
        "/settings/password",
        "/settings/password?done=1",
        "/share?path=Docs",
        "/versions?path=Docs",
        "/admin/users",
        "/admin/users?q=zzz",
        "/admin/users/manage?name=anna",
        "/admin/users/delete?name=anna",
        "/admin/events",
        "/admin/status",
        "/admin/server",
        "/admin/security",
        "/admin/server",
        "/shares",
        "/recent",
        "/files?sort=size&dir=desc",
        "/action/delete?path=Docs",
    ];
    for u in pages {
        let r = get(&e, u, &root).await;
        assert!(
            r.status.is_success() || r.status.is_client_error(),
            "{u} {}",
            r.status
        );
        assert!(r.text().contains("<html lang=\"de\""), "{u}");
    }
    // forms that answer with pages
    post_form(
        &e,
        "/settings/password",
        &root,
        &[
            ("csrf", &csrf),
            ("current", "wrong-current-pw"),
            ("new", "brand-new-password-42"),
            ("again", "brand-new-password-42"),
        ],
    )
    .await;
    post_form(
        &e,
        "/settings/password",
        &root,
        &[
            ("csrf", &csrf),
            ("current", PW),
            ("new", "brand-new-password-42"),
            ("again", "different"),
        ],
    )
    .await;
    post_form(
        &e,
        "/devices/create",
        &root,
        &[("csrf", &csrf), ("name", "tablet")],
    )
    .await;
    post_form(&e, "/admin/status/check", &root, &[("csrf", &csrf)]).await;
    post_form(
        &e,
        "/action/mkdir",
        &root,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await; // conflict page
    let html = get(&e, "/files", &root).await.text();
    assert!(html.contains("Dateien") && html.contains(">Abmelden<") && html.contains("Heute, "));
    assert!(
        get(&e, "/admin/users", &root)
            .await
            .text()
            .contains("Benutzer hinzufügen")
    );

    // public link and sign-in pages follow Accept-Language
    let de = [("accept-language", "de-DE,de;q=0.9,en;q=0.5")];
    let r = send(&e, "GET", "/login", &de, Body::empty()).await;
    assert!(r.text().contains("<html lang=\"de\"") && r.text().contains("Benutzername"));
    let r = send(&e, "GET", "/s/doesnotexist1", &de, Body::empty()).await;
    assert!(r.text().contains("Link nicht gefunden"));
    let r = send(
        &e,
        "GET",
        "/login",
        &[("accept-language", "fr")],
        Body::empty(),
    )
    .await;
    assert!(r.text().contains("<html lang=\"en\""));

    // choosing "same as browser" falls back to Accept-Language
    post_form(
        &e,
        "/settings/profile",
        &root,
        &[
            ("csrf", &csrf),
            ("display_name", ""),
            ("email", ""),
            ("language", "auto"),
        ],
    )
    .await;
    assert!(
        get(&e, "/files", &root)
            .await
            .text()
            .contains("<html lang=\"en\"")
    );
    let r = send(
        &e,
        "GET",
        "/files",
        &[("cookie", &root), ("accept-language", "de")],
        Body::empty(),
    )
    .await;
    assert!(r.text().contains("<html lang=\"de\""));

    // second step with a ticket, and a switched-on state
    post_form(
        &e,
        "/settings/profile",
        &root,
        &[
            ("csrf", &csrf),
            ("display_name", ""),
            ("email", ""),
            ("language", "de"),
        ],
    )
    .await;
    let setup = get(&e, "/settings/2fa", &root).await.text();
    let secret = between(&setup, "<p><code>", "</code>");
    let r = post_form(
        &e,
        "/settings/2fa",
        &root,
        &[("csrf", &csrf), ("code", &totp_now(&secret, 0))],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.text().contains("Wiederherstellungscodes"),
        "{}",
        r.text().chars().take(3000).collect::<String>()
    );
    assert!(
        get(&e, "/devices", &root)
            .await
            .text()
            .contains("Zwei-Faktor-Authentifizierung")
    );
    assert!(
        get(&e, "/admin/users/manage?name=root", &root)
            .await
            .text()
            .contains("<html lang=\"de\"")
    );
    post_form(
        &e,
        "/settings/2fa",
        &root,
        &[("csrf", &csrf), ("code", "000000")],
    )
    .await;
    let de = [("accept-language", "de")];
    let page = send(&e, "GET", "/login", &de, Body::empty()).await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let r = post_form(
        &e,
        "/login",
        &lc,
        &[("csrf", &tok), ("user", "root"), ("password", PW)],
    )
    .await;
    let ticket = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_2fa="))
        .expect("ticket")
        .split(';')
        .next()
        .expect("p")
        .to_owned();
    for u in ["/login/2fa", "/login/2fa?recovery=1"] {
        let r = send(
            &e,
            "GET",
            u,
            &[("cookie", &ticket), ("accept-language", "de")],
            Body::empty(),
        )
        .await;
        assert!(r.text().contains("Schritt 2 von 2"), "{u}");
    }
    let page = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", &ticket), ("accept-language", "de")],
        Body::empty(),
    )
    .await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let r = send(
        &e,
        "POST",
        "/login/2fa",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &format!("{ticket}; {lc}")),
            ("origin", &origin()),
            ("accept-language", "de"),
        ],
        Body::from(form(&[("csrf", &tok), ("code", "000000")])),
    )
    .await;
    assert!(r.text().contains("falsch"));

    let missing = rostdav_web::missing_translations();
    assert!(
        missing.is_empty(),
        "missing German translations: {missing:#?}"
    );
}

#[tokio::test]
async fn static_assets_are_revalidated_not_cached_blindly() {
    let e = env().await;
    let r = send(&e, "GET", "/static/app.css", &[], Body::empty()).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.h("cache-control"), "no-cache");
    let etag = r.h("etag").to_owned();
    assert!(etag.starts_with('"'));
    let r = send(
        &e,
        "GET",
        "/static/app.css",
        &[("if-none-match", &etag)],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(r.body.is_empty());
    let r = send(
        &e,
        "GET",
        "/static/app.css",
        &[("if-none-match", "\"other\"")],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn fonts_are_served_from_the_same_origin() {
    let e = env().await;
    for name in ["Inter-latin.woff2", "JetBrainsMono-500-latin.woff2"] {
        let r = send(&e, "GET", &format!("/static/{name}"), &[], Body::empty()).await;
        assert_eq!(r.status, StatusCode::OK, "{name}");
        assert_eq!(r.h("content-type"), "font/woff2");
        assert_eq!(&r.body[..4], b"wOF2");
    }
    let css = send(&e, "GET", "/static/app.css", &[], Body::empty())
        .await
        .text();
    assert!(
        css.contains("/static/Inter-latin.woff2")
            && !css.contains("fonts.googleapis")
            && !css.contains("gstatic")
    );
}

// ---- two-factor authentication (ADR 0007) ----------------------------------------------------

fn totp_now(secret_b32: &str, offset: i64) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut key) = (0u32, 0u32, Vec::new());
    for c in secret_b32.bytes() {
        buf = (buf << 5) | B32.iter().position(|b| *b == c).expect("base32") as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push(((buf >> bits) & 0xff) as u8);
        }
    }
    // One base step for the whole test binary (it runs for seconds, well inside the
    // server's +-1 step window), so a 30 s boundary in the middle of a test cannot turn
    // "the same code again" into a new, valid code.
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let step = *BASE.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs()
            / 30
    });
    let counter = u64::try_from(i64::try_from(step).expect("step") + offset).expect("counter");
    let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).expect("key");
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = usize::from(h[19] & 15);
    let v = (u32::from(h[o] & 0x7f) << 24)
        | (u32::from(h[o + 1]) << 16)
        | (u32::from(h[o + 2]) << 8)
        | u32::from(h[o + 3]);
    format!("{:06}", v % 1_000_000)
}

fn between(html: &str, start: &str, end: &str) -> String {
    let i = html
        .find(start)
        .unwrap_or_else(|| panic!("{start} not found"))
        + start.len();
    html[i..].split(end).next().expect("end").to_owned()
}

/// anna turns 2FA on; returns her session cookie, the secret and the recovery codes.
async fn enable_2fa(e: &Env, user: &str) -> (String, String, Vec<String>) {
    let c = login(e, user).await;
    let csrf = page_csrf(e, &c).await;
    let page = get(e, "/settings/2fa", &c).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains("<svg") && html.contains("Cannot scan?"));
    let secret = between(&html, "<p><code>", "</code>");
    let r = post_form(
        e,
        "/settings/2fa",
        &c,
        &[("csrf", &csrf), ("code", &totp_now(&secret, 0))],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.h("cache-control"), "no-store");
    let codes: Vec<String> = r
        .text()
        .split("<li><code>")
        .skip(1)
        .map(|s| s.split("</code>").next().expect("c").to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    (c, secret, codes)
}

async fn password_step(e: &Env, user: &str) -> Res {
    let page = send(e, "GET", "/login", &[], Body::empty()).await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    post_form(
        e,
        "/login",
        &lc,
        &[("csrf", &tok), ("user", user), ("password", PW)],
    )
    .await
}

#[tokio::test]
async fn two_factor_setup_rules() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let d = get(&e, "/devices", &c).await.text();
    assert!(
        d.contains("Two-factor authentication")
            && d.contains(">Off<")
            && d.contains("/settings/2fa")
    );
    // csrf and wrong code
    let setup = get(&e, "/settings/2fa", &c).await.text();
    let secret = between(&setup, "<p><code>", "</code>");
    assert!(
        get(&e, "/settings/2fa", &c).await.text().contains(&secret),
        "the pending setup is shown again"
    );
    assert_eq!(
        post_form(
            &e,
            "/settings/2fa",
            &c,
            &[("csrf", "forged"), ("code", &totp_now(&secret, 0))]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &e,
            "/settings/2fa",
            &c,
            &[("csrf", &csrf), ("code", "000000")]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    // still off: password sign-in has no second step
    assert!(!get(&e, "/devices", &c).await.text().contains(">On<"));
    let r = password_step(&e, "anna").await;
    assert_eq!(r.h("location"), "/files");

    let (c, secret, codes) = enable_2fa(&e, "bob").await;
    let d = get(&e, "/devices", &c).await.text();
    assert!(d.contains(">On<") && d.contains("10 recovery codes left"));
    // setup again while on: back to the devices page
    assert_eq!(
        get(&e, "/settings/2fa", &c).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(secret.len() >= 32 && codes[0].len() == 14);
    // the secret and the codes are not in the page again
    assert!(!d.contains(&secret) && !d.contains(&codes[0]));
}

#[tokio::test]
async fn two_factor_sign_in_second_step() {
    let e = env().await;
    let (_c, secret, codes) = enable_2fa(&e, "anna").await;

    let r = password_step(&e, "anna").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/login/2fa");
    assert!(
        r.cookie("rostdav_session").is_none(),
        "no session before the code"
    );
    let tc = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_2fa="))
        .expect("ticket cookie");
    for flag in ["HttpOnly", "SameSite=Lax", "Path=/login", "Max-Age=300"] {
        assert!(tc.contains(flag), "{tc}");
    }
    let ticket = tc.split(';').next().expect("pair").to_owned();
    assert_eq!(
        get(&e, "/files", &ticket).await.status,
        StatusCode::SEE_OTHER,
        "the ticket opens nothing else"
    );
    assert_eq!(
        send(
            &e,
            "GET",
            "/remote.php/dav/files/anna/",
            &[("cookie", &ticket)],
            Body::empty()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // without a ticket the page sends you back
    let r = send(&e, "GET", "/login/2fa", &[], Body::empty()).await;
    assert_eq!(r.h("location"), "/login");
    let r = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", "rostdav_2fa=1.99999999999.deadbeef")],
        Body::empty(),
    )
    .await;
    assert_eq!(r.h("location"), "/login", "forged ticket");

    let page = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(
        html.contains("Step 2 of 2")
            && html.contains("one-time-code")
            && html.contains("No access to the app?")
    );
    assert!(
        page.h("content-security-policy")
            .contains("default-src 'none'")
    );
    let rec = send(
        &e,
        "GET",
        "/login/2fa?recovery=1",
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await
    .text();
    assert!(rec.contains("xxxx-xxxx-xxxx") && rec.contains("Use the authenticator app instead"));

    let lc = page.cookie("rostdav_login").expect("login cookie");
    let tok = extract_csrf(&html);
    let both = format!("{ticket}; {lc}");
    // csrf / origin / wrong code
    assert_eq!(
        post_form(
            &e,
            "/login/2fa",
            &both,
            &[("csrf", "forged"), ("code", &totp_now(&secret, 1))]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let r = send(
        &e,
        "POST",
        "/login/2fa",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &both),
            ("origin", "http://evil.test"),
        ],
        Body::from(form(&[("csrf", &tok), ("code", &totp_now(&secret, 1))])),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bad = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", "000000")],
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert!(
        bad.cookie("rostdav_session").is_none() && bad.text().contains("wrong or has been used")
    );
    // the setup code (already used) is replay-protected; the next step's code works
    let replay = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &totp_now(&secret, 0))],
    )
    .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED, "replay");
    let ok = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &totp_now(&secret, 1))],
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER, "{}", ok.text());
    assert_eq!(ok.h("location"), "/files");
    let session = ok.cookie("rostdav_session").expect("session");
    assert!(
        ok.cookies()
            .iter()
            .any(|c| c.starts_with("rostdav_2fa=;") && c.contains("Max-Age=0")),
        "ticket cleared"
    );
    assert_eq!(get(&e, "/files", &session).await.status, StatusCode::OK);
    // the same code again is refused
    let again = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &totp_now(&secret, 1))],
    )
    .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);

    // recovery code: once
    let r = password_step(&e, "anna").await;
    let ticket = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_2fa="))
        .expect("t")
        .split(';')
        .next()
        .expect("p")
        .to_owned();
    let page = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let both = format!("{ticket}; {lc}");
    let ok = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &codes[0].to_uppercase())],
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER, "{}", ok.text());
    let used = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &codes[0])],
    )
    .await;
    assert_eq!(used.status, StatusCode::UNAUTHORIZED);
    let c = ok.cookie("rostdav_session").expect("session");
    assert!(
        get(&e, "/devices", &c)
            .await
            .text()
            .contains("9 recovery codes left")
    );
}

#[tokio::test]
async fn two_factor_brute_force_is_locked_out() {
    let e = env().await;
    let (_c, secret, _codes) = enable_2fa(&e, "anna").await;
    let r = password_step(&e, "anna").await;
    let ticket = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_2fa="))
        .expect("t")
        .split(';')
        .next()
        .expect("p")
        .to_owned();
    let page = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let both = format!("{ticket}; {lc}");
    for _ in 0..5 {
        assert_eq!(
            post_form(
                &e,
                "/login/2fa",
                &both,
                &[("csrf", &tok), ("code", "000000")]
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let locked = post_form(
        &e,
        "/login/2fa",
        &both,
        &[("csrf", &tok), ("code", &totp_now(&secret, 1))],
    )
    .await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text()
    );
    assert!(!locked.h("retry-after").is_empty());
    assert!(locked.cookie("rostdav_session").is_none());
}

#[tokio::test]
async fn two_factor_blocks_account_password_on_webdav_only() {
    let e = env().await;
    let anna = e
        .state
        .authenticate("anna", PW, "192.0.2.9".parse().expect("ip"))
        .await
        .expect("auth");
    let app = e.state.device_create(&anna, "phone").await.expect("device");
    let basic = |p: &str| {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("anna:{p}"))
        )
    };
    let dav = |auth: String| {
        let e = &e;
        async move {
            send(
                e,
                "PROPFIND",
                "/remote.php/dav/files/anna/",
                &[("authorization", &auth), ("depth", "0")],
                Body::empty(),
            )
            .await
            .status
        }
    };
    assert_eq!(dav(basic(PW)).await, StatusCode::MULTI_STATUS, "before 2FA");
    enable_2fa(&e, "anna").await;
    assert_eq!(
        dav(basic(PW)).await,
        StatusCode::UNAUTHORIZED,
        "account password refused"
    );
    assert_eq!(
        dav(basic(&app)).await,
        StatusCode::MULTI_STATUS,
        "app password still works"
    );
    let r = send(
        &e,
        "GET",
        "/ocs/v2.php/cloud/user?format=json",
        &[("authorization", &basic(PW)), ("ocs-apirequest", "true")],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn two_factor_disable_and_new_codes_need_password_and_code() {
    let e = env().await;
    let (c, secret, codes) = enable_2fa(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    assert!(
        get(&e, "/settings/2fa/disable", &c)
            .await
            .text()
            .contains("Turn off two-factor authentication")
    );
    assert!(get(&e, "/settings/2fa/codes", &c).await.status.is_success());

    // forged csrf, wrong password, wrong code
    assert_eq!(
        post_form(
            &e,
            "/settings/2fa/disable",
            &c,
            &[
                ("csrf", "forged"),
                ("password", PW),
                ("code", &totp_now(&secret, 1))
            ]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &e,
            "/settings/2fa/disable",
            &c,
            &[
                ("csrf", &csrf),
                ("password", "wrong-password-1"),
                ("code", &totp_now(&secret, 1))
            ]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_form(
            &e,
            "/settings/2fa/disable",
            &c,
            &[("csrf", &csrf), ("password", PW), ("code", "000000")]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(get(&e, "/devices", &c).await.text().contains(">On<"));

    // new codes with a recovery code: shown once, old ones stop working
    let r = post_form(
        &e,
        "/settings/2fa/codes",
        &c,
        &[("csrf", &csrf), ("password", PW), ("code", &codes[0])],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.h("cache-control"), "no-store");
    let new: Vec<String> = r
        .text()
        .split("<li><code>")
        .skip(1)
        .map(|s| s.split("</code>").next().expect("c").to_owned())
        .collect();
    assert_eq!(new.len(), 10);
    assert!(new.iter().all(|n| !codes.contains(n)));
    let r = password_step(&e, "anna").await;
    let ticket = r
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("rostdav_2fa="))
        .expect("t")
        .split(';')
        .next()
        .expect("p")
        .to_owned();
    let page = send(
        &e,
        "GET",
        "/login/2fa",
        &[("cookie", &ticket)],
        Body::empty(),
    )
    .await;
    let (lc, tok) = (
        page.cookie("rostdav_login").expect("c"),
        extract_csrf(&page.text()),
    );
    let both = format!("{ticket}; {lc}");
    assert_eq!(
        post_form(
            &e,
            "/login/2fa",
            &both,
            &[("csrf", &tok), ("code", &codes[1])]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED,
        "old code"
    );

    // turn off with the current code
    let r = post_form(
        &e,
        "/settings/2fa/disable",
        &c,
        &[
            ("csrf", &csrf),
            ("password", PW),
            ("code", &totp_now(&secret, 1)),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(get(&e, "/devices", &c).await.text().contains(">Off<"));
    assert_eq!(password_step(&e, "anna").await.h("location"), "/files");
}

#[tokio::test]
async fn administrator_can_reset_two_factor() {
    let e = env().await;
    let (ca, _secret, _codes) = enable_2fa(&e, "anna").await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let manage = get(&e, "/admin/users/manage?name=anna", &root).await.text();
    assert!(
        manage.contains("Two-factor authentication is on for this user")
            && manage.contains("two-factor-reset")
    );
    assert!(
        get(&e, "/admin/users/manage?name=bob", &root)
            .await
            .text()
            .contains("is off for this user")
    );
    // the user list marks who has it on (anna only)
    let list = get(&e, "/admin/users", &root).await.text();
    assert_eq!(list.matches(">2FA</span>").count(), 1, "{list}");
    assert!(
        get(&e, "/admin/users/two-factor-reset?name=anna", &root)
            .await
            .text()
            .contains("Reset two-factor authentication for")
    );

    // not for normal users, not without a token
    let csrf_a = page_csrf(&e, &ca).await;
    assert_eq!(
        get(&e, "/admin/users/two-factor-reset?name=anna", &ca)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &e,
            "/admin/users/two-factor-reset",
            &ca,
            &[("csrf", &csrf_a), ("name", "anna")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &e,
            "/admin/users/two-factor-reset",
            &root,
            &[("csrf", "forged"), ("name", "anna")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(password_step(&e, "anna").await.h("location"), "/login/2fa");

    let r = post_form(
        &e,
        "/admin/users/two-factor-reset",
        &root,
        &[("csrf", &csrf), ("name", "anna")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(
        get(&e, "/files", &ca).await.status,
        StatusCode::SEE_OTHER,
        "her browser sessions ended"
    );
    assert_eq!(password_step(&e, "anna").await.h("location"), "/files");
    assert!(
        !get(&e, "/admin/users", &root)
            .await
            .text()
            .contains(">2FA</span>"),
        "the mark is gone after the reset"
    );
    let log = get(&e, "/admin/events", &root).await.text();
    assert!(log.contains("admin.2fa_reset") && log.contains("auth.2fa_enabled"));
}

#[tokio::test]
async fn login_flow_page_asks_for_the_code() {
    let e = env().await;
    let (_c, secret, _codes) = enable_2fa(&e, "anna").await;
    let flow = e
        .state
        .start_login_flow("Nextcloud Android")
        .await
        .expect("flow");
    let url = format!("/login/v2/flow/{}", flow.login_token);
    let page = send(&e, "GET", &url, &[], Body::empty()).await;
    let csrf = extract_csrf(&page.text());
    let post = |fields: Vec<(&'static str, String)>| {
        let (e, url) = (&e, url.clone());
        async move {
            let f: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            send(
                e,
                "POST",
                &url,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("origin", &origin()),
                ],
                Body::from(form(&f)),
            )
            .await
        }
    };
    let r = post(vec![
        ("csrf", csrf.clone()),
        ("user", "anna".into()),
        ("password", PW.into()),
        ("action", "allow".into()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    assert!(
        html.contains("Step 2 of 2")
            && html.contains("Nextcloud Android")
            && !html.contains("Device connected")
    );
    assert!(
        e.state
            .poll_login_flow(&flow.poll_token)
            .await
            .expect("poll")
            .is_none(),
        "nothing granted yet"
    );
    let ticket = between(&html, "name=\"ticket\" value=\"", "\"");

    // toggle to the recovery code field keeps the ticket
    let r = post(vec![
        ("csrf", csrf.clone()),
        ("ticket", ticket.clone()),
        ("action", "recovery".into()),
    ])
    .await;
    assert!(r.text().contains("xxxx-xxxx-xxxx") && r.text().contains(&ticket));
    // wrong code, forged csrf, forged ticket
    let r = post(vec![
        ("csrf", csrf.clone()),
        ("ticket", ticket.clone()),
        ("code", "000000".into()),
        ("action", "second".into()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.text().contains("wrong or has been used"));
    let r = post(vec![
        ("csrf", "forged".into()),
        ("ticket", ticket.clone()),
        ("code", totp_now(&secret, 1)),
        ("action", "second".into()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post(vec![
        ("csrf", csrf.clone()),
        ("ticket", "1.99999999999.deadbeef".into()),
        ("code", totp_now(&secret, 1)),
        ("action", "second".into()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        e.state
            .poll_login_flow(&flow.poll_token)
            .await
            .expect("poll")
            .is_none()
    );

    let r = post(vec![
        ("csrf", csrf),
        ("ticket", ticket),
        ("code", totp_now(&secret, 1)),
        ("action", "second".into()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("Device connected"));
    let granted = e
        .state
        .poll_login_flow(&flow.poll_token)
        .await
        .expect("poll")
        .expect("credentials");
    assert_eq!(granted.login_name, "anna");
}

fn dav_basic(user: &str, pw: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"))
    )
}

async fn dav_status(e: &Env, user: &str, pw: &str) -> StatusCode {
    send(
        e,
        "PROPFIND",
        &format!("/remote.php/dav/files/{user}/"),
        &[("authorization", &dav_basic(user, pw)), ("depth", "0")],
        Body::empty(),
    )
    .await
    .status
}

#[tokio::test]
async fn admin_sees_and_lifts_lockouts() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    assert!(
        get(&e, "/admin/security", &root)
            .await
            .text()
            .contains("Nobody is locked out.")
    );

    for _ in 0..10 {
        assert_eq!(
            dav_status(&e, "bob", "wrong-wrong-wrong").await,
            StatusCode::UNAUTHORIZED
        );
    }
    // blocked now, even with the right password
    assert_eq!(
        dav_status(&e, "bob", PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let page = get(&e, "/admin/security", &root).await.text();
    assert!(page.contains("<td>bob</td>"), "{page}");
    assert!(!page.contains("Nobody is locked out."));
    assert!(page.contains("name=\"key\" value=\"user:bob\""));

    // forged token: nothing happens
    let r = post_form(
        &e,
        "/admin/security/unlock",
        &root,
        &[
            ("csrf", "forged"),
            ("key", "user:bob"),
            ("kind", "password"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        dav_status(&e, "bob", PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );

    let r = post_form(
        &e,
        "/admin/security/unlock",
        &root,
        &[("csrf", &csrf), ("key", "user:bob"), ("kind", "password")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = get(&e, "/admin/security", &root).await.text();
    assert!(!page.contains("name=\"key\" value=\"user:bob\""));
    let ev = get(&e, "/admin/events", &root).await.text();
    assert!(ev.contains("admin.unlocked") && ev.contains("user:bob"));
}

#[tokio::test]
async fn maintenance_mode_pauses_the_apps_but_not_the_admin() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let status = || async {
        send(&e, "GET", "/status.php", &[], Body::empty())
            .await
            .text()
    };
    assert!(status().await.contains("\"maintenance\":false"));
    assert_eq!(dav_status(&e, "anna", PW).await, StatusCode::MULTI_STATUS);

    let r = post_form(
        &e,
        "/admin/security/maintenance",
        &root,
        &[("csrf", &csrf), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(status().await.contains("\"maintenance\":true"));
    assert_eq!(
        dav_status(&e, "anna", PW).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let r = send(
        &e,
        "GET",
        "/ocs/v2.php/cloud/user?format=json",
        &[
            ("authorization", &dav_basic("anna", PW)),
            ("ocs-apirequest", "true"),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.text().contains("\"statuscode\":503"), "{}", r.text());
    // WebDAV: the reference's Sabre error (fixture: occ maintenance:mode --on, Nextcloud 35.0.2)
    let d = send(
        &e,
        "PROPFIND",
        "/remote.php/dav/files/anna/",
        &[("authorization", &dav_basic("anna", PW))],
        Body::empty(),
    )
    .await;
    assert_eq!(d.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        d.text()
            .contains("OCA\\DAV\\Exception\\ServerMaintenanceMode")
            && d.text().contains("System is in maintenance mode."),
        "{}",
        d.text()
    );
    assert!(d.h("content-type").starts_with("application/xml"));
    // the web interface and the health check stay up
    assert_eq!(
        get(&e, "/admin/security", &root).await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(&e, "GET", "/healthz", &[], Body::empty()).await.status,
        StatusCode::OK
    );
    assert!(e.state.maintenance());

    let r = post_form(
        &e,
        "/admin/security/maintenance",
        &root,
        &[("csrf", &csrf), ("on", "0")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(status().await.contains("\"maintenance\":false"));
    assert_eq!(dav_status(&e, "anna", PW).await, StatusCode::MULTI_STATUS);
    let ev = get(&e, "/admin/events", &root).await.text();
    assert!(ev.contains("admin.maintenance_on") && ev.contains("admin.maintenance_off"));
}

#[tokio::test]
async fn shares_overview_lists_and_stops() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    let csrf_b = page_csrf(&e, &cb).await;
    post_form(
        &e,
        "/action/mkdir",
        &ca,
        &[("csrf", &csrf), ("dir", ""), ("name", "Team")],
    )
    .await;

    // nothing yet, and the page needs a sign-in
    let page = get(&e, "/shares", &ca).await.text();
    assert!(page.contains("You share nothing yet.") && page.contains("Nobody shares anything"));
    assert_eq!(
        send(&e, "GET", "/shares", &[], Body::empty()).await.status,
        StatusCode::SEE_OTHER
    );

    post_form(
        &e,
        "/share/user",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("user", "bob"),
            ("perms", "1"),
        ],
    )
    .await;
    post_form(
        &e,
        "/share/link",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Team"),
            ("perms", "1"),
            ("password", ""),
            ("expire", ""),
        ],
    )
    .await;

    let page = get(&e, "/shares", &ca).await.text();
    assert!(page.contains("href=\"/share?path=Team\""), "{page}");
    assert!(page.contains("<td>bob</td>") && page.contains("/s/"));
    assert!(page.contains("View only") && page.contains("Stop sharing"));
    assert!(
        page.contains("Nobody shares anything"),
        "anna receives nothing"
    );

    // bob sees it as received, with a link into his files and no stop button
    let page = get(&e, "/shares", &cb).await.text();
    assert!(page.contains("<td>anna</td>") && page.contains("href=\"/files/Team\""));
    assert!(page.contains("You share nothing yet.") && !page.contains("Stop sharing"));

    // ids are anna's: bob cannot stop them, a forged token does nothing
    let id = between(
        &get(&e, "/shares", &ca).await.text(),
        "name=\"id\" value=\"",
        "\"",
    );
    let r = post_form(&e, "/shares/delete", &cb, &[("csrf", &csrf_b), ("id", &id)]).await;
    assert_ne!(
        r.status,
        StatusCode::SEE_OTHER,
        "bob may not stop anna's share"
    );
    let r = post_form(
        &e,
        "/shares/delete",
        &ca,
        &[("csrf", "forged"), ("id", &id)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        get(&e, "/shares", &ca)
            .await
            .text()
            .contains("<td>bob</td>")
    );

    // anna stops the user share; the link stays
    let r = post_form(&e, "/shares/delete", &ca, &[("csrf", &csrf), ("id", &id)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = get(&e, "/shares", &ca).await.text();
    assert!(!page.contains("<td>bob</td>") && page.contains("/s/"));
    assert!(
        get(&e, "/shares", &cb)
            .await
            .text()
            .contains("Nobody shares anything")
    );
}

#[tokio::test]
async fn files_sort_by_column_with_folders_first() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    post_form(
        &e,
        "/action/mkdir",
        &c,
        &[("csrf", &csrf), ("dir", ""), ("name", "Zeta")],
    )
    .await;
    for (n, body) in [("a.txt", "xxxxx"), ("b.txt", "x"), ("c.txt", "xxx")] {
        upload(
            &e,
            &c,
            &[
                ("csrf", None, &csrf),
                ("dir", None, ""),
                ("file", Some(n), body),
            ],
        )
        .await;
    }
    let order = |html: &str| -> Vec<&'static str> {
        let mut v: Vec<(usize, &'static str)> = ["Zeta", "a.txt", "b.txt", "c.txt"]
            .into_iter()
            .filter_map(|n| html.find(&format!("<span>{n}</span>")).map(|i| (i, n)))
            .collect();
        v.sort_unstable();
        v.into_iter().map(|(_, n)| n).collect()
    };
    let html = get(&e, "/files", &c).await.text();
    assert_eq!(order(&html), ["Zeta", "a.txt", "b.txt", "c.txt"]);
    assert!(
        html.contains("aria-sort=\"ascending\"")
            && html.contains("href=\"/files?sort=size&amp;dir=asc\"")
    );
    // the active column offers the opposite direction
    assert!(html.contains("href=\"/files?sort=name&amp;dir=desc\""));

    let html = get(&e, "/files?sort=size&dir=asc", &c).await.text();
    assert_eq!(order(&html), ["Zeta", "b.txt", "c.txt", "a.txt"]);
    let html = get(&e, "/files?sort=size&dir=desc", &c).await.text();
    assert_eq!(
        order(&html),
        ["Zeta", "a.txt", "c.txt", "b.txt"],
        "folders stay first"
    );
    assert!(html.contains("aria-sort=\"descending\""));
    let html = get(&e, "/files?sort=name&dir=desc", &c).await.text();
    assert_eq!(order(&html), ["Zeta", "c.txt", "b.txt", "a.txt"]);
    // the filter is kept in the header links; unknown columns fall back to the name
    let html = get(&e, "/files?q=txt&sort=bogus%22%3E", &c).await.text();
    assert!(html.contains("sort=size&amp;dir=asc&amp;q=txt"));
    assert_eq!(order(&html), ["a.txt", "b.txt", "c.txt"]);
    assert!(!html.contains("bogus"));
}

#[tokio::test]
async fn recent_lists_own_files_newest_first_without_trash() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    assert!(
        get(&e, "/recent", &ca)
            .await
            .text()
            .contains("No files yet.")
    );
    assert_eq!(
        send(&e, "GET", "/recent", &[], Body::empty()).await.status,
        StatusCode::SEE_OTHER
    );
    post_form(
        &e,
        "/action/mkdir",
        &ca,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    for (dir, n) in [("", "first.txt"), ("Docs", "second.txt"), ("", "gone.txt")] {
        upload(
            &e,
            &ca,
            &[
                ("csrf", None, &csrf),
                ("dir", None, dir),
                ("file", Some(n), "x"),
            ],
        )
        .await;
    }
    // the same second for all: the later upload counts as newer
    post_form(
        &e,
        "/action/delete",
        &ca,
        &[("csrf", &csrf), ("path", "gone.txt")],
    )
    .await;

    let html = get(&e, "/recent", &ca).await.text();
    let first = html.find("<span>first.txt</span>").expect("first");
    let second = html.find("<span>second.txt</span>").expect("second");
    assert!(second < first, "newest first");
    assert!(!html.contains("gone.txt"), "trash is not listed");
    assert!(
        html.contains("href=\"/files/Docs?sel=second.txt\""),
        "{html}"
    );
    assert!(html.contains("href=\"/files?sel=first.txt\""));
    // other users see nothing of it
    let html = get(&e, "/recent", &cb).await.text();
    assert!(html.contains("No files yet.") && !html.contains("first.txt"));
}

#[tokio::test]
async fn admin_adjusts_limits_and_goes_back_to_default() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("Adjustable limits") && page.contains("Versions kept per file"));
    assert!(
        !page.contains("action=\"/admin/server/reset\""),
        "nothing changed yet"
    );

    let post = |key: &'static str, value: &'static str| {
        let (e, root, csrf) = (&e, &root, &csrf);
        async move {
            post_form(
                e,
                "/admin/server/set",
                root,
                &[("csrf", csrf), ("key", key), ("value", value)],
            )
            .await
        }
    };
    let r = post("versioning.max_versions", "7").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(
        page.contains("value=\"7\"") && page.contains("In the file: 50"),
        "{page}"
    );
    assert!(page.contains("action=\"/admin/server/reset\""));

    // it is in force: a new user gets the new default quota
    assert_eq!(
        post("limits.default_quota", "1G").await.status,
        StatusCode::SEE_OTHER
    );
    post_form(
        &e,
        "/admin/users/create",
        &root,
        &[("csrf", &csrf), ("name", "neo"), ("password", PW)],
    )
    .await;
    let list = e
        .state
        .users_list(&rostdav_app::Actor::Cli)
        .await
        .expect("list");
    assert_eq!(
        list.iter()
            .find(|u| u.name == "neo")
            .expect("neo")
            .quota_bytes,
        Some(1 << 30)
    );

    // bad values and unknown keys change nothing
    for (key, value) in [
        ("versioning.max_versions", "5000"),
        ("versioning.max_versions", "-1"),
        ("limits.upload_retention_hours", "0"),
        ("limits.default_quota", "10X"),
    ] {
        let r = post(key, value).await;
        assert!(r.status.is_client_error(), "{key}={value}: {}", r.status);
    }
    for key in ["security.totp_key", "web.session_idle_hours", "nonsense"] {
        assert_eq!(post(key, "1").await.status, StatusCode::NOT_FOUND, "{key}");
    }
    assert!(
        get(&e, "/admin/server", &root)
            .await
            .text()
            .contains("value=\"7\"")
    );

    // back to default: the file value is in force again and the mark is gone
    let r = post_form(
        &e,
        "/admin/server/reset",
        &root,
        &[("csrf", &csrf), ("key", "versioning.max_versions")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // the quota change is still there, so a reset form is still offered
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("value=\"50\"") && page.contains("action=\"/admin/server/reset\""));
    post_form(
        &e,
        "/admin/server/reset",
        &root,
        &[("csrf", &csrf), ("key", "limits.default_quota")],
    )
    .await;
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("value=\"50\""));
    assert!(
        !page.contains("action=\"/admin/server/reset\""),
        "the mark is gone"
    );
    let log = get(&e, "/admin/events", &root).await.text();
    assert!(log.contains("admin.setting_changed") && log.contains("versioning.max_versions"));
}

#[tokio::test]
async fn adjusting_limits_is_for_administrators_with_a_token() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf_a = page_csrf(&e, &ca).await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    for uri in ["/admin/server/set", "/admin/server/reset"] {
        let r = post_form(
            &e,
            uri,
            &ca,
            &[
                ("csrf", &csrf_a),
                ("key", "versioning.max_versions"),
                ("value", "1"),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} as a normal user");
        let r = post_form(
            &e,
            uri,
            &root,
            &[
                ("csrf", "forged"),
                ("key", "versioning.max_versions"),
                ("value", "1"),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} with a forged token");
    }
    assert!(
        get(&e, "/admin/server", &root)
            .await
            .text()
            .contains("value=\"50\"")
    );
    let _ = csrf;
}

#[tokio::test]
async fn changed_limits_survive_a_restart_and_the_file_wins() {
    use rostdav_app::{Actor, Tunable};
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().join("data");
    let value = |st: &rostdav_app::AppState, t: Tunable| {
        st.tunables(&Actor::Cli)
            .expect("tunables")
            .into_iter()
            .find(|v| v.tunable == t)
            .expect("known")
    };
    {
        let st = rostdav::build_state(&cfg).await.expect("state");
        st.set_tunable(&Actor::Cli, "trash.retention_days", "9")
            .await
            .expect("set");
        // the same value as the file: nothing is stored
        st.set_tunable(&Actor::Cli, "audit.retention_days", "365")
            .await
            .expect("same as the file");
    }
    let st = rostdav::build_state(&cfg).await.expect("state again");
    let v = value(&st, Tunable::TrashRetentionDays);
    assert_eq!((v.value.as_str(), v.changed, v.locked), ("9", true, false));
    assert!(!value(&st, Tunable::EventLogRetentionDays).changed);

    // now the file (or an environment variable) sets it: the stored change is ignored, the
    // setting is locked and cannot be changed in the interface
    cfg.trash.retention_days = 14;
    cfg.set_explicitly.insert("trash.retention_days".to_owned());
    let st = rostdav::build_state(&cfg)
        .await
        .expect("state with the file value");
    let v = value(&st, Tunable::TrashRetentionDays);
    assert_eq!((v.value.as_str(), v.changed, v.locked), ("14", false, true));
    for r in [
        st.set_tunable(&Actor::Cli, "trash.retention_days", "1")
            .await,
        st.reset_tunable(&Actor::Cli, "trash.retention_days").await,
    ] {
        assert!(matches!(r, Err(rostdav_core::Error::Conflict(_))), "{r:?}");
    }
    assert_eq!(value(&st, Tunable::TrashRetentionDays).value, "14");
    // the unlocked ones still work
    st.set_tunable(&Actor::Cli, "versioning.max_versions", "3")
        .await
        .expect("set");
    assert_eq!(value(&st, Tunable::MaxVersions).value, "3");
}

#[tokio::test]
async fn limits_set_by_configuration_are_shown_but_not_editable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().join("data");
    cfg.versioning.max_versions = 12;
    cfg.set_explicitly
        .insert("versioning.max_versions".to_owned());
    let state = rostdav::build_state(&cfg).await.expect("state");
    state.add_user("root", PW, true).await.expect("admin");
    let e = Env {
        app: rostdav::http::router_with(
            state.clone(),
            &rostdav::http::HttpOptions::from_config(&cfg),
        ),
        state,
        _dir: dir,
    };
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("Set by configuration") && page.contains("value=\"12\" disabled"));
    let r = post_form(
        &e,
        "/admin/server/set",
        &root,
        &[
            ("csrf", &csrf),
            ("key", "versioning.max_versions"),
            ("value", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(
        get(&e, "/admin/server", &root)
            .await
            .text()
            .contains("value=\"12\" disabled")
    );
}

/// Header-only pictures: enough for the server's checks, not viewable.
fn png_header(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    v.extend(w.to_be_bytes());
    v.extend(h.to_be_bytes());
    v.extend([8, 6, 0, 0, 0]);
    v
}

async fn upload_avatar(e: &Env, cookie: &str, csrf: &str, file: &[u8], csrf_first: bool) -> Res {
    let b = "XB";
    let field = |name: &str, filename: Option<&str>, content: &[u8]| {
        let mut v =
            format!("--{b}\r\nContent-Disposition: form-data; name=\"{name}\"").into_bytes();
        if let Some(f) = filename {
            v.extend(
                format!("; filename=\"{f}\"\r\nContent-Type: application/octet-stream")
                    .into_bytes(),
            );
        }
        v.extend(b"\r\n\r\n");
        v.extend(content);
        v.extend(b"\r\n");
        v
    };
    let (c, f) = (
        field("csrf", None, csrf.as_bytes()),
        field("file", Some("me.png"), file),
    );
    let mut body = if csrf_first {
        [c, f].concat()
    } else {
        [f, c].concat()
    };
    body.extend(format!("--{b}--\r\n").into_bytes());
    let o = origin();
    send(
        e,
        "POST",
        "/settings/avatar",
        &[
            (
                "content-type",
                &format!("multipart/form-data; boundary={b}"),
            ),
            ("cookie", cookie),
            ("origin", &o),
        ],
        Body::from(body),
    )
    .await
}

#[tokio::test]
async fn profile_picture_upload_show_and_remove() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    let page = get(&e, "/settings", &ca).await.text();
    assert!(page.contains("Profile picture") && !page.contains("avatar-big"));
    assert_eq!(
        get(&e, "/avatar/anna/128", &ca).await.status,
        StatusCode::NOT_FOUND
    );

    let pic = png_header(64, 64);
    let r = upload_avatar(&e, &ca, &csrf, &pic, true).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let r = get(&e, "/avatar/anna/128", &ca).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, pic);
    assert_eq!(r.h("content-type"), "image/png");
    assert_eq!(r.h("x-content-type-options"), "nosniff");
    assert!(r.h("content-security-policy").contains("sandbox"));
    let etag = r.h("etag").to_owned();
    assert!(!etag.is_empty());
    let o = origin();
    let _ = o;
    let r = send(
        &e,
        "GET",
        "/avatar/anna/128",
        &[("cookie", &ca), ("if-none-match", &etag)],
        Body::empty(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(
        get(&e, "/settings", &ca)
            .await
            .text()
            .contains("avatar-big")
    );

    // other signed-in users may see it (as in Nextcloud); strangers may not; no picture is a 404
    assert_eq!(get(&e, "/avatar/anna/64", &cb).await.status, StatusCode::OK);
    assert_eq!(
        get(&e, "/avatar/bob/64", &cb).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&e, "/avatar/nobody/64", &cb).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&e, "GET", "/avatar/anna/64", &[], Body::empty())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // a JPEG replaces it
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8];
    jpeg.extend(48u16.to_be_bytes());
    jpeg.extend(48u16.to_be_bytes());
    jpeg.extend([1, 1, 0x11, 0]);
    assert_eq!(
        upload_avatar(&e, &ca, &csrf, &jpeg, true).await.status,
        StatusCode::SEE_OTHER
    );
    let r = get(&e, "/avatar/anna/64", &ca).await;
    assert_eq!(
        (r.h("content-type"), r.body.as_slice()),
        ("image/jpeg", jpeg.as_slice())
    );
    assert_ne!(r.h("etag"), etag);

    // remove: only with a token; bob cannot remove anna's
    let r = post_form(&e, "/settings/avatar/delete", &ca, &[("csrf", "forged")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(get(&e, "/avatar/anna/64", &ca).await.status, StatusCode::OK);
    let r = post_form(&e, "/settings/avatar/delete", &ca, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        get(&e, "/avatar/anna/64", &ca).await.status,
        StatusCode::NOT_FOUND
    );
    let log = get(&e, "/admin/events", &login(&e, "root").await)
        .await
        .text();
    assert!(log.contains("user.avatar_set") && log.contains("user.avatar_removed"));
}

#[tokio::test]
async fn profile_picture_refuses_other_files() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf = page_csrf(&e, &ca).await;
    let big = {
        let mut v = png_header(64, 64);
        v.resize(256 * 1024 + 1, 0);
        v
    };
    for (what, file) in [
        (
            "svg",
            b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>".to_vec(),
        ),
        ("gif", b"GIF89a\x40\0\x40\0".to_vec()),
        ("text", b"just text".to_vec()),
        ("empty", Vec::new()),
        ("too small", png_header(8, 8)),
        ("too wide", png_header(2000, 100)),
        ("too big", big),
    ] {
        let r = upload_avatar(&e, &ca, &csrf, &file, true).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{what}: {}", r.text());
        assert!(r.text().contains("class=\"err\""), "{what}");
    }
    // the token must come first and be right
    let r = upload_avatar(&e, &ca, &csrf, &png_header(64, 64), false).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = upload_avatar(&e, &ca, "forged", &png_header(64, 64), true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&e, "/avatar/anna/64", &ca).await.status,
        StatusCode::NOT_FOUND,
        "nothing stored"
    );
}

#[tokio::test]
async fn apps_fetch_the_picture_with_an_app_password() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf = page_csrf(&e, &ca).await;
    let pic = png_header(64, 64);
    upload_avatar(&e, &ca, &csrf, &pic, true).await;
    let app = e
        .state
        .create_app_password(
            e.state
                .authenticate("bob", PW, "127.0.0.1".parse().expect("ip"))
                .await
                .expect("bob")
                .user_id,
            "phone",
        )
        .await
        .expect("app password");
    let get_as = |uri: &'static str, auth: Option<String>| {
        let e = &e;
        async move {
            let mut h = Vec::new();
            if let Some(a) = &auth {
                h.push(("authorization", a.as_str()));
            }
            send(e, "GET", uri, &h, Body::empty()).await
        }
    };
    let r = get_as("/index.php/avatar/anna/64", Some(dav_basic("bob", &app))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        (r.h("content-type"), r.body.as_slice()),
        ("image/png", pic.as_slice())
    );
    assert_eq!(r.h("x-content-type-options"), "nosniff");
    // without or with wrong credentials; unknown user or no picture: 404
    assert_eq!(
        get_as("/index.php/avatar/anna/64", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_as(
            "/index.php/avatar/anna/64",
            Some(dav_basic("bob", "wrong-wrong-wrong"))
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    for uri in ["/index.php/avatar/bob/64", "/index.php/avatar/nobody/64"] {
        assert_eq!(
            get_as(uri, Some(dav_basic("bob", &app))).await.status,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
}

async fn json_post(e: &Env, uri: &str, cookie: &str, csrf: Option<&str>, body: &str) -> Res {
    let o = origin();
    let mut h = vec![
        ("cookie", cookie),
        ("origin", o.as_str()),
        ("content-type", "application/json"),
    ];
    if let Some(c) = csrf {
        h.push(("x-csrf-token", c));
    }
    send(e, "POST", uri, &h, Body::from(body.to_owned())).await
}

#[tokio::test]
async fn folder_uploads_make_folders_one_at_a_time_and_files_go_into_them() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf = page_csrf(&e, &ca).await;
    let mk = |path: &'static str| {
        let (e, ca, csrf) = (&e, &ca, &csrf);
        async move {
            json_post(
                e,
                "/web/mkdir",
                ca,
                Some(csrf),
                &format!("{{\"path\":\"{path}\"}}"),
            )
            .await
        }
    };

    // created, then "already there" is fine, children need their parent
    let r = mk("Photos").await;
    assert_eq!(
        (r.status, r.text().contains("\"created\":true")),
        (StatusCode::CREATED, true)
    );
    let r = mk("Photos").await;
    assert_eq!(
        (r.status, r.text().contains("\"created\":false")),
        (StatusCode::OK, true)
    );
    assert_eq!(mk("Photos/2026").await.status, StatusCode::CREATED);
    assert_eq!(
        mk("Nope/Child").await.status,
        StatusCode::CONFLICT,
        "no parent"
    );

    // a file with that name is a conflict; bad names are refused
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf),
            ("dir", None, ""),
            ("file", Some("f.txt"), "x"),
        ],
    )
    .await;
    assert_eq!(mk("f.txt").await.status, StatusCode::CONFLICT);
    for bad in ["", "..", "a/../b", "Photos/..", "."] {
        let r = json_post(
            &e,
            "/web/mkdir",
            &ca,
            Some(&csrf),
            &format!("{{\"path\":\"{bad}\"}}"),
        )
        .await;
        assert!(r.status.is_client_error(), "{bad:?}: {}", r.status);
        assert!(
            !e.state
                .users_list(&rostdav_app::Actor::Cli)
                .await
                .expect("list")
                .is_empty()
        );
    }
    let r = json_post(&e, "/web/mkdir", &ca, Some(&csrf), "not json").await;
    assert!(r.status.is_client_error());

    // token and sign-in are required; trees are separate per user
    assert_eq!(
        json_post(&e, "/web/mkdir", &ca, None, "{\"path\":\"X\"}")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_post(&e, "/web/mkdir", &ca, Some("forged"), "{\"path\":\"X\"}")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = send(
        &e,
        "POST",
        "/web/mkdir",
        &[("content-type", "application/json"), ("origin", &origin())],
        Body::from("{\"path\":\"X\"}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let cb = login(&e, "bob").await;
    assert_eq!(
        get(&e, "/files/Photos", &cb).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&e, "/files/X", &ca).await.status,
        StatusCode::NOT_FOUND,
        "nothing made without a token"
    );

    // a file lands in the nested folder through the chunked API (what the script does)
    let id = "w-test-1";
    assert_eq!(
        api(
            &e,
            "POST",
            &format!("/web/upload/{id}"),
            &ca,
            Some(&csrf),
            vec![]
        )
        .await
        .status,
        StatusCode::CREATED
    );
    // the script starts a transfer with POST and reads it only when it exists already
    assert_eq!(
        api(
            &e,
            "POST",
            &format!("/web/upload/{id}"),
            &ca,
            Some(&csrf),
            vec![]
        )
        .await
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        api(
            &e,
            "PUT",
            &format!("/web/upload/{id}/000000"),
            &ca,
            Some(&csrf),
            b"inside".to_vec()
        )
        .await
        .status,
        StatusCode::OK
    );
    let r = json_post(
        &e,
        &format!("/web/upload/{id}/finish"),
        &ca,
        Some(&csrf),
        "{\"dir\":\"Photos/2026\",\"name\":\"n.txt\",\"total\":6}",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = get(&e, "/download/Photos/2026/n.txt", &ca).await;
    assert_eq!(
        (r.status, r.body.as_slice()),
        (StatusCode::OK, &b"inside"[..])
    );
    assert!(get(&e, "/files/Photos", &ca).await.text().contains("2026"));
}

#[tokio::test]
async fn pages_offer_dropzones_and_load_the_scripts_the_policy_allows() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let files = get(&e, "/files", &ca).await;
    let html = files.text();
    assert!(
        html.contains("class=\"dropzone dropzone-compact\"") && html.contains("/static/upload.js")
    );
    assert!(html.contains("or drop files and folders anywhere on this page"));
    let settings = get(&e, "/settings", &ca).await;
    let html = settings.text();
    assert!(html.contains("id=\"avatar-zone\"") && html.contains("accept=\"image/*\""));
    assert!(html.contains("/static/copy.js") && html.contains("/static/avatar.js"));
    // the scripts are plain files from the same origin: the policy needs no inline script
    let csp = settings.h("content-security-policy").to_owned();
    assert!(
        csp.contains("script-src 'self'")
            && !csp.contains("unsafe-inline")
            && !csp.contains("unsafe-eval")
    );
    assert!(!html.contains("<script>"), "no inline script");
    for (name, needle) in [
        ("upload.js", "webkitGetAsEntry"),
        ("avatar.js", "createImageBitmap"),
    ] {
        let r = send(&e, "GET", &format!("/static/{name}"), &[], Body::empty()).await;
        assert_eq!(r.status, StatusCode::OK, "{name}");
        assert!(r.h("content-type").starts_with("text/javascript"));
        assert!(r.text().contains(needle), "{name}");
    }
}

#[tokio::test]
async fn sign_in_pages_show_the_full_logo_beside_the_form() {
    let e = env().await;
    let flow = e
        .state
        .start_login_flow("Nextcloud-Android/3.30")
        .await
        .expect("flow");
    for (what, uri) in [
        ("sign-in", "/login".to_owned()),
        (
            "device connection",
            format!("/login/v2/flow/{}", flow.login_token),
        ),
    ] {
        let r = send(&e, "GET", &uri, &[], Body::empty()).await;
        assert_eq!(r.status, StatusCode::OK, "{what}");
        let html = r.text();
        // brand panel and form side by side; the logo of assets/brand is in the page itself
        assert!(
            html.contains("<main class=\"auth\">") && html.contains("class=\"auth-brand\""),
            "{what}"
        );
        assert!(html.contains("<section class=\"auth-form\">"), "{what}");
        assert!(
            html.contains("<svg class=\"auth-logo\" viewBox=\"0 0 480 128\" role=\"img\" aria-label=\"Rostdav\">"),
            "{what}: inline logo"
        );
        assert!(
            html.contains(
                "<tspan fill=\"#F4EFE8\">rost</tspan><tspan fill=\"#E8783A\">dav</tspan>"
            ),
            "{what}: wordmark"
        );
        assert!(
            !html.contains("<rect width=\"480\" height=\"128\""),
            "{what}: the dark tile of the file is left out"
        );
        assert!(
            !html.contains("class=\"brand\"") && !html.contains("class=\"hero\""),
            "{what}: old header gone"
        );
        assert!(
            html.contains("Your files, on your own server.")
                && html.contains("Works with the Nextcloud apps"),
            "{what}"
        );
        // the form is still there and nothing needs an inline script or an image from elsewhere
        assert!(
            html.contains("name=\"password\"") && html.contains("name=\"csrf\""),
            "{what}"
        );
        assert!(
            !html.contains("<script>") && !html.contains("<img"),
            "{what}"
        );
        let csp = r.h("content-security-policy");
        assert!(
            csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
            "{what}: {csp}"
        );
    }
    // German
    let r = send(
        &e,
        "GET",
        "/login",
        &[("accept-language", "de-DE,de;q=0.9")],
        Body::empty(),
    )
    .await;
    let html = r.text();
    assert!(
        html.contains("Deine Dateien auf deinem eigenen Server.")
            && html.contains("Optionale Zwei-Faktor-Anmeldung")
    );
    // the wordmark font is one the page serves, so the inline logo can use it
    let css = send(&e, "GET", "/static/app.css", &[], Body::empty())
        .await
        .text();
    assert!(css.contains("\"Inter\"") && css.contains(".auth-brand{"));
}

#[tokio::test]
async fn the_profile_picture_shows_in_the_header_and_in_the_user_list() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &ca).await;
    let header = |html: &str| -> String {
        let i = html
            .find("<summary class=\"avatar\"")
            .expect("account icon");
        html[i..html[i..].find("</summary>").map_or(html.len(), |j| i + j)].to_owned()
    };

    // no picture: the first letter, in the header and in the list
    let icon = header(&get(&e, "/files", &ca).await.text());
    assert!(icon.contains(">A") && !icon.contains("<img"), "{icon}");
    let list = get(&e, "/admin/users", &root).await.text();
    assert!(!list.contains("/avatar/"), "nobody has a picture yet");

    // with a picture: an image of the version, in the header, in the list and in the details
    upload_avatar(&e, &ca, &csrf, &png_header(64, 64), true).await;
    let icon = header(&get(&e, "/files", &ca).await.text());
    assert!(icon.contains("<img src=\"/avatar/anna/64?v="), "{icon}");
    let v1 = icon
        .split("?v=")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("version")
        .to_owned();
    assert!(!v1.is_empty());
    let list = get(&e, "/admin/users", &root).await.text();
    assert!(
        list.contains(&format!("/avatar/anna/64?v={v1}")),
        "anna has her picture in the list"
    );
    assert_eq!(
        list.matches("/avatar/").count(),
        1,
        "bob and root still show a letter"
    );
    let detail = get(&e, "/admin/users/manage?name=anna", &root).await.text();
    assert!(detail.contains(&format!("/avatar/anna/64?v={v1}")));
    // the settings page uses the same address, so a new picture is not hidden by the cache
    assert!(
        get(&e, "/settings", &ca)
            .await
            .text()
            .contains(&format!("avatar-big\" src=\"/avatar/anna/64?v={v1}\""))
    );

    // another picture is another address
    let mut other = png_header(32, 48);
    other.extend_from_slice(b"different bytes");
    upload_avatar(&e, &ca, &csrf, &other, true).await;
    let icon = header(&get(&e, "/files", &ca).await.text());
    let v2 = icon
        .split("?v=")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("version")
        .to_owned();
    assert_ne!(v1, v2);
    // the address with the version serves that picture
    assert_eq!(
        get(&e, &format!("/avatar/anna/64?v={v2}"), &ca)
            .await
            .status,
        StatusCode::OK
    );

    // removed: the letter again
    post_form(&e, "/settings/avatar/delete", &ca, &[("csrf", &csrf)]).await;
    let icon = header(&get(&e, "/files", &ca).await.text());
    assert!(icon.contains(">A") && !icon.contains("<img"), "{icon}");
    assert!(
        !get(&e, "/admin/users", &root)
            .await
            .text()
            .contains("/avatar/")
    );
}

#[tokio::test]
async fn the_about_page_shows_version_licence_and_release_notes() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let page = get(&e, "/about", &ca).await.text();
    assert!(page.contains(rostdav_core::VERSION), "version");
    assert!(page.contains("MIT OR Apache-2.0"), "licence");
    assert!(page.contains("https://github.com/pierrejochem/rostdav"));
    // the notes of the running version come from CHANGELOG.md, open, and marked as installed
    assert!(page.contains("Release notes") && page.contains("<details class=\"release\" open>"));
    assert!(page.contains("Installed"));
    // reachable from the navigation of every page, and only with a sign-in
    assert!(
        get(&e, "/files", &ca)
            .await
            .text()
            .contains("href=\"/about\"")
    );
    assert_eq!(
        send(&e, "GET", "/about", &[], Body::empty()).await.status,
        StatusCode::SEE_OTHER
    );
}

/// A one-answer HTTP server on localhost standing in for the GitHub API.
async fn fake_releases(body: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let url = format!("http://{}/latest", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    url
}

#[tokio::test]
async fn the_version_check_is_off_until_an_administrator_turns_it_on() {
    let e = env().await;
    let root = login(&e, "root").await;
    let anna = login(&e, "anna").await;
    let release = serde_json::json!({
        "tag_name": "v99.1.0",
        "html_url": "https://github.com/pierrejochem/rostdav/releases/tag/v99.1.0",
        "published_at": "2026-12-01T10:00:00Z",
        "body": "### Added\n\n- A shiny <b>thing</b> with `code`",
    })
    .to_string();
    e.state.set_update_source(&fake_releases(release).await);

    // off: says so, offers to turn on, nothing was asked
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("The version check is off.") && page.contains("Turn on"));
    assert!(!page.contains("is available"));

    // turning it on needs the CSRF value and an administrator
    let csrf = page_csrf(&e, &root).await;
    let r = post_form(
        &e,
        "/admin/server/update",
        &root,
        &[("csrf", "wrong"), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let csrf_a = page_csrf(&e, &anna).await;
    let r = post_form(
        &e,
        "/admin/server/update",
        &anna,
        &[("csrf", &csrf_a), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        get(&e, "/admin/server", &root)
            .await
            .text()
            .contains("The version check is off.")
    );

    let r = post_form(
        &e,
        "/admin/server/update",
        &root,
        &[("csrf", &csrf), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("Version 99.1.0 is available"), "{page}");
    // the notes are shown as text and formatted, never as markup
    assert!(page.contains("<code>code</code>") && page.contains("&lt;b&gt;thing&lt;/b&gt;"));
    assert!(!page.contains("<b>thing</b>"));
    assert!(page.contains("href=\"https://github.com/pierrejochem/rostdav/releases/tag/v99.1.0\""));

    // "check now" and "turn off" need the same checks, and off means off again
    let r = post_form(
        &e,
        "/admin/server/update/check",
        &anna,
        &[("csrf", &csrf_a), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/admin/server/update/check",
        &root,
        &[("csrf", &csrf), ("on", "1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    post_form(
        &e,
        "/admin/server/update",
        &root,
        &[("csrf", &csrf), ("on", "0")],
    )
    .await;
    assert!(
        get(&e, "/admin/server", &root)
            .await
            .text()
            .contains("The version check is off.")
    );
}

/// Answers by path with fixed bodies (404 otherwise); stands in for GitHub.
async fn fake_github(routes: Vec<(String, Vec<u8>)>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let found = routes.iter().find(|(p, _)| *p == path);
            let (status, body) = match found {
                Some((_, b)) => (200, b.clone()),
                None => (404, Vec::new()),
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    base
}

#[tokio::test]
async fn an_administrator_installs_a_signed_update_with_the_password() {
    use std::os::unix::fs::PermissionsExt;
    // fixtures: a test key (the secret half was thrown away) and a signed "program"
    const KEY: &str = "untrusted comment: minisign public key: FB5BD003E2F3A363\nRWRjo/PiA9Bb+xu5Pjf2QwaS6RWaVjOu+zz7l58y8m2TrUKG0w5Feu76\n";
    const NEW: &str = "#!/bin/sh\necho \"rostdav 99.1.0\"\n";
    const SIG: &str = "untrusted comment: rostdav test\nRURjo/PiA9Bb+6ZQZC2r8ObmLr3Cm9aFCr8GxRQQ4EIl3+SSqrHl/k0f6w01dCxh+iHwV35b3sBS0+FFzRmivh7nvjvX5iF/5QE=\ntrusted comment: timestamp:1\n1gbe8hLTc1wjXzd6YyEvgz7oilHj9LXVRlj1nHcExL2WSon6+JVoU4LN1MZ+vetQYiIdzGWx4jlxZt5Q9cNhCg==\n";
    let e = env().await;
    let root = login(&e, "root").await;
    let anna = login(&e, "anna").await;
    let target = match std::env::consts::ARCH {
        "x86_64" => "x86_64-unknown-linux-gnu",
        "aarch64" => "aarch64-unknown-linux-gnu",
        _ => return, // no release file for this machine: the form is not offered either
    };
    let release = serde_json::json!({
        "tag_name": "v99.1.0",
        "html_url": "https://github.com/pierrejochem/rostdav/releases/tag/v99.1.0",
        "published_at": "2026-12-01T10:00:00Z",
        "body": "### Added\n\n- A thing",
    })
    .to_string();
    let file = format!("/dl/v99.1.0/rostdav-99.1.0-{target}");
    let base = fake_github(vec![
        ("/latest".into(), release.into_bytes()),
        (file.clone(), NEW.as_bytes().to_vec()),
        (format!("{file}.minisig"), SIG.as_bytes().to_vec()),
    ])
    .await;
    e.state.set_update_source(&format!("{base}/latest"));
    let dir = tempfile::tempdir().expect("dir");
    let exe = dir.path().join("rostdav");
    std::fs::write(&exe, "old program").expect("exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("mode");
    e.state
        .set_updater_for_tests(Some(KEY), &exe, &format!("{base}/dl"), false);

    let csrf = page_csrf(&e, &root).await;
    post_form(
        &e,
        "/admin/server/update",
        &root,
        &[("csrf", &csrf), ("on", "1")],
    )
    .await;
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(
        page.contains("Install version 99.1.0") && page.contains("name=\"password\""),
        "{page}"
    );

    // wrong CSRF value, a non-administrator, and a wrong password change nothing
    let url = "/admin/server/update/install";
    let r = post_form(&e, url, &root, &[("csrf", "wrong"), ("password", PW)]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let csrf_a = page_csrf(&e, &anna).await;
    let r = post_form(&e, url, &anna, &[("csrf", &csrf_a), ("password", PW)]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        url,
        &root,
        &[("csrf", &csrf), ("password", "falsches-passwort-1")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("The password is wrong"));
    assert_eq!(std::fs::read_to_string(&exe).expect("exe"), "old program");
    assert!(!e.state.restart_requested());

    // the right password installs it
    let r = post_form(&e, url, &root, &[("csrf", &csrf), ("password", PW)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("Version 99.1.0 is installed"));
    assert_eq!(std::fs::read_to_string(&exe).expect("exe"), NEW);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("rostdav.previous")).expect("previous"),
        "old program"
    );
    assert!(e.state.restart_requested());
}

#[tokio::test]
async fn a_container_is_told_to_pull_the_image_instead() {
    let e = env().await;
    let root = login(&e, "root").await;
    let release = serde_json::json!({
        "tag_name": "v99.1.0",
        "html_url": "https://github.com/pierrejochem/rostdav/releases/tag/v99.1.0",
        "body": "",
    })
    .to_string();
    let base = fake_github(vec![("/latest".into(), release.into_bytes())]).await;
    e.state.set_update_source(&format!("{base}/latest"));
    e.state.set_updater_for_tests(
        Some("untrusted comment: x\nRWQ"),
        std::path::Path::new("/nonexistent/rostdav"),
        &base,
        true,
    );
    let csrf = page_csrf(&e, &root).await;
    post_form(
        &e,
        "/admin/server/update",
        &root,
        &[("csrf", &csrf), ("on", "1")],
    )
    .await;
    let page = get(&e, "/admin/server", &root).await.text();
    assert!(page.contains("runs from a container image") && !page.contains("name=\"password\""));
    let r = post_form(
        &e,
        "/admin/server/update/install",
        &root,
        &[("csrf", &csrf), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(!e.state.restart_requested());
}

#[tokio::test]
async fn phones_get_a_tab_bar_and_a_more_page_with_the_rest() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let root = login(&e, "root").await;

    // four tabs on every signed-in page; the current place is marked, More for the rest
    let files = get(&e, "/files", &ca).await.text();
    let bar = files
        .split("<nav class=\"tabbar\"")
        .nth(1)
        .expect("tab bar");
    let bar = bar.split("</nav>").next().expect("tab bar end");
    for href in ["/files", "/recent", "/shares", "/more"] {
        assert!(bar.contains(&format!("href=\"{href}\"")), "{href}");
    }
    assert_eq!(bar.matches("aria-current=\"page\"").count(), 1);
    assert!(files.contains("viewport-fit=cover"));
    let settings = get(&e, "/settings", &ca).await.text();
    let bar = settings
        .split("<nav class=\"tabbar\"")
        .nth(1)
        .expect("tab bar");
    assert!(
        bar.split("</nav>")
            .next()
            .expect("end")
            .contains("href=\"/more\" aria-current=\"page\"")
    );

    // More lists the rest; Administration only for administrators
    let more = get(&e, "/more", &ca).await;
    assert_eq!(more.status, StatusCode::OK);
    let text = more.text();
    for href in ["/search", "/trash", "/devices", "/settings", "/about"] {
        assert!(text.contains(&format!("href=\"{href}\"")), "{href}");
    }
    assert!(text.contains("action=\"/logout\""));
    assert!(!text.contains("/admin/users"));
    assert!(
        get(&e, "/more", &root)
            .await
            .text()
            .contains("href=\"/admin/users\"")
    );

    // signed out: no page, no list
    let anon = send(&e, "GET", "/more", &[], Body::empty()).await;
    assert!(
        anon.status.is_redirection() || anon.status == StatusCode::UNAUTHORIZED,
        "{}",
        anon.status
    );
    assert!(!anon.text().contains("/devices"));

    // a selected file gets a way to close the sheet; no selection, none
    let sel = get(&e, "/files?sel=none.txt", &ca).await.text();
    assert!(!sel.contains("class=\"sheet-close\""));
    let css = send(&e, "GET", "/static/app.css", &[], Body::empty())
        .await
        .text();
    assert!(css.contains(".tabbar") && css.contains("safe-area-inset-bottom"));
}

#[tokio::test]
async fn menus_close_when_you_click_elsewhere_press_esc_or_open_another() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    // the menus are <details class="pop">; the page script closes them
    let page = get(&e, "/files", &ca).await.text();
    assert!(page.contains("<details class=\"pop"), "the page has menus");
    assert!(page.contains("src=\"/static/dropdown.js\""));
    let js = send(&e, "GET", "/static/dropdown.js", &[], Body::empty()).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.h("content-type").starts_with("text/javascript"));
    let text = js.text();
    // click elsewhere, Esc, another menu opening, focus moving away
    for needle in [
        "\"click\"",
        "Escape",
        "\"toggle\"",
        "\"focusin\"",
        "details.pop",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[tokio::test]
async fn the_search_page_finds_names_in_all_folders_and_shares_and_nothing_else() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    let csrf_b = page_csrf(&e, &cb).await;

    // it is in the navigation and needs a sign-in
    assert!(
        get(&e, "/files", &ca)
            .await
            .text()
            .contains("href=\"/search\"")
    );
    assert_eq!(
        send(&e, "GET", "/search?q=x", &[], Body::empty())
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(
        get(&e, "/search", &ca)
            .await
            .text()
            .contains("Type part of a name")
    );

    post_form(
        &e,
        "/action/mkdir",
        &ca,
        &[("csrf", &csrf), ("dir", ""), ("name", "Docs")],
    )
    .await;
    for (dir, name) in [
        ("Docs", "Caf\u{e9} Plan.txt"),
        ("", "plan-b.txt"),
        ("", "<b>x.txt"),
    ] {
        upload(
            &e,
            &ca,
            &[
                ("csrf", None, &csrf),
                ("dir", None, dir),
                ("file", Some(name), "x"),
            ],
        )
        .await;
    }
    // case, accents and the decomposed spelling of the accent make no difference
    for q in ["plan", "PLAN", "cafe", "cafe%CC%81"] {
        let page = get(&e, &format!("/search?q={q}"), &ca).await.text();
        assert!(page.contains("Plan.txt"), "{q}");
    }
    let page = get(&e, "/search?q=plan", &ca).await.text();
    assert!(page.contains("plan-b.txt") && page.contains("/files/Docs?sel=Caf%C3%A9%20Plan.txt"));
    // scope and type
    let page = get(&e, "/search?q=plan&scope=Docs", &ca).await.text();
    assert!(page.contains("Plan.txt") && !page.contains("plan-b.txt"));
    let page = get(&e, "/search?q=docs&kind=folders", &ca).await.text();
    assert!(page.contains("href=\"/files/Docs\""));
    assert!(
        !get(&e, "/search?q=docs&kind=files", &ca)
            .await
            .text()
            .contains("href=\"/files/Docs\"")
    );
    // nothing found, and what was typed is shown escaped, never as markup
    let page = get(&e, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", &ca)
        .await
        .text();
    assert!(page.contains("Nothing found") && !page.contains("<script>alert"));
    let page = get(&e, "/search?q=%3Cb%3E", &ca).await.text();
    assert!(page.contains("&lt;b&gt;x.txt") && !page.contains("<b>x.txt"));

    // another user finds none of it; a bad scope is an error, not a leak
    assert!(
        !get(&e, "/search?q=plan", &cb)
            .await
            .text()
            .contains("Plan.txt")
    );
    let r = get(&e, "/search?q=plan&scope=Docs", &cb).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // a received share shows up under its mount, and goes away when it is stopped
    post_form(
        &e,
        "/share/user",
        &ca,
        &[
            ("csrf", &csrf),
            ("path", "Docs"),
            ("user", "bob"),
            ("perms", "1"),
        ],
    )
    .await;
    let page = get(&e, "/search?q=plan", &cb).await.text();
    assert!(
        page.contains("Plan.txt") && page.contains("/files/Docs?sel="),
        "{page}"
    );
    assert!(!page.contains("plan-b.txt"));
    // stopped: gone from bob's search at once
    let overview = get(&e, "/shares", &ca).await.text();
    let id = overview
        .split("name=\"id\" value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("share id")
        .to_owned();
    post_form(&e, "/shares/delete", &ca, &[("csrf", &csrf), ("id", &id)]).await;
    assert!(
        !get(&e, "/search?q=plan", &cb)
            .await
            .text()
            .contains("Plan.txt")
    );
    let _ = csrf_b;
}

#[tokio::test]
async fn search_results_are_paged_and_the_files_filter_offers_the_global_search() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let csrf = page_csrf(&e, &ca).await;
    for i in 0..53 {
        upload(
            &e,
            &ca,
            &[
                ("csrf", None, &csrf),
                ("dir", None, ""),
                ("file", Some(&format!("item-{i:02}.txt")), "x"),
            ],
        )
        .await;
    }
    let p0 = get(&e, "/search?q=item", &ca).await.text();
    assert!(
        p0.contains("item-00.txt") && p0.contains("item-49.txt") && !p0.contains("item-50.txt")
    );
    assert!(p0.contains("page=1") && !p0.contains("Previous"));
    let p1 = get(&e, "/search?q=item&page=1", &ca).await.text();
    assert!(
        p1.contains("item-50.txt") && p1.contains("item-52.txt") && !p1.contains("item-49.txt")
    );
    assert!(p1.contains("Previous") && !p1.contains("page=2"));
    // the instant filter of the Files page: no match leads to the search of everything
    let page = get(&e, "/files?q=nomatchatall", &ca).await.text();
    assert!(
        page.contains("Nothing matches the filter.") && page.contains("/search?q=nomatchatall")
    );
}

#[tokio::test]
async fn the_search_page_finds_words_in_files_and_shows_a_safe_snippet() {
    let e = env().await;
    let ca = login(&e, "anna").await;
    let cb = login(&e, "bob").await;
    let csrf = page_csrf(&e, &ca).await;
    upload(
        &e,
        &ca,
        &[
            ("csrf", None, &csrf),
            ("dir", None, ""),
            (
                "file",
                Some("minutes.txt"),
                "The team agreed on the <script>alert(1)</script> zeppelin budget today.",
            ),
        ],
    )
    .await;
    // not yet read by the indexer
    assert!(
        !get(&e, "/search?q=zeppelin", &ca)
            .await
            .text()
            .contains("minutes.txt")
    );
    for _ in 0..5 {
        if e.state.indexer_pass().await.expect("pass").pending == 0 {
            break;
        }
    }
    let page = get(&e, "/search?q=zeppelin", &ca).await.text();
    assert!(
        page.contains("minutes.txt") && page.contains("In the text"),
        "{page}"
    );
    // the searched word is marked, the rest of the file's text is escaped
    assert!(page.contains("<mark>zeppelin</mark>"));
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!page.contains("<script>alert(1)</script>"));
    // a link to the file's folder with the file selected
    assert!(page.contains("/files?sel=minutes.txt"));
    // somebody else finds nothing, neither the name nor the text
    let other = get(&e, "/search?q=zeppelin", &cb).await.text();
    assert!(!other.contains("minutes.txt") && !other.contains("zeppelin</mark>"));
    // an administrator sees the index in the administration; others get 403
    let root = login(&e, "root").await;
    let admin = get(&e, "/admin/server", &root).await.text();
    assert!(admin.contains("Search index") && admin.contains("Files in the index"));
    assert_eq!(
        get(&e, "/admin/server", &ca).await.status,
        StatusCode::FORBIDDEN
    );
    // the setting is there; turning content off hides the hit again
    assert!(admin.contains("search.content_indexing"));
    let csrf_root = page_csrf(&e, &root).await;
    post_form(
        &e,
        "/admin/server/set",
        &root,
        &[
            ("csrf", &csrf_root),
            ("key", "search.content_indexing"),
            ("value", "0"),
        ],
    )
    .await;
    assert!(
        !get(&e, "/search?q=zeppelin", &ca)
            .await
            .text()
            .contains("minutes.txt")
    );
}

// ---- sign-in with the RustMFA phone (ADR 0014) --------------------------------------------------

use rostdav_app::testkit;

/// The password step of `user`, then the second-step page: the cookies and the form value.
struct Step {
    /// `rostdav_2fa=…; rostdav_login=…`
    cookies: String,
    ticket: String,
    csrf: String,
    html: String,
}

async fn second_step(e: &Env, user: &str) -> Step {
    let r = password_step(e, user).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let ticket = r.cookie("rostdav_2fa").expect("ticket cookie");
    let page = get(e, "/login/2fa", &ticket).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let lc = page.cookie("rostdav_login").expect("login cookie");
    let html = page.text();
    Step {
        cookies: format!("{ticket}; {lc}"),
        ticket,
        csrf: extract_csrf(&html),
        html,
    }
}

/// Presses "Send to my phone": the number page (and its cookies).
async fn send_to_phone(e: &Env, s: &Step) -> Res {
    post_form(e, "/login/2fa/phone", &s.cookies, &[("csrf", &s.csrf)]).await
}

fn challenge_id_of(html: &str) -> String {
    let i = html
        .find("name=\"id\" value=\"")
        .expect("challenge id field")
        + 17;
    html[i..].split('"').next().expect("id").to_owned()
}

async fn phone_user(e: &Env, user: &str, device: &str) {
    testkit::enroll_existing(&e.state, user, device).await;
}

#[tokio::test]
async fn second_step_offers_only_the_phone_when_there_is_no_totp() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    assert!(s.html.contains("action=\"/login/2fa/phone\""), "{}", s.html);
    assert!(s.html.contains("Send to my phone"));
    assert!(
        !s.html.contains("name=\"code\""),
        "no code form without TOTP"
    );
}

#[tokio::test]
async fn second_step_offers_phone_and_code_when_both_are_on() {
    let e = env().await;
    let (_c, _secret, _codes) = enable_2fa(&e, "anna").await;
    phone_user(&e, "anna", "dev_a").await;
    let s = second_step(&e, "anna").await;
    assert!(s.html.contains("Send to my phone") && s.html.contains("name=\"code\""));
}

#[tokio::test]
async fn a_get_never_creates_a_challenge() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    for uri in ["/login/2fa", "/login/2fa/phone", "/login/2fa/phone/finish"] {
        let r = get(&e, uri, &s.cookies).await;
        assert!(r.status != StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert!(
        testkit::pending_challenge_ids(&e.state, "dev_b")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn sending_to_the_phone_needs_csrf_and_origin() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let r = post_form(&e, "/login/2fa/phone", &s.cookies, &[("csrf", "forged")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        &e,
        "POST",
        "/login/2fa/phone",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &s.cookies),
            ("origin", "http://evil.test"),
        ],
        Body::from(form(&[("csrf", &s.csrf)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(&e, "/login/2fa/phone", "", &[("csrf", &s.csrf)]).await;
    assert_eq!(
        r.h("location"),
        "/login",
        "no ticket goes back to the password"
    );
    assert!(
        testkit::pending_challenge_ids(&e.state, "dev_b")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn approve_then_finish_opens_a_session() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let r = send_to_phone(&e, &s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.h("cache-control"), "no-store");
    let page = r.text();
    let id = challenge_id_of(&page);
    assert!(page.contains("/static/phone.js") && page.contains("data-status-url"));
    assert!(
        page.contains("data-login-url=\"/login\""),
        "a run-out sign-in goes to the sign-in page"
    );
    assert!(
        page.contains("class=\"phone-number\""),
        "the number is shown"
    );
    let status_uri = format!("/login/2fa/phone/status?id={id}");
    let st = get(&e, &status_uri, &s.ticket).await;
    assert_eq!(st.status, StatusCode::OK);
    assert_eq!(st.h("cache-control"), "no-store");
    assert_eq!(st.text(), r#"{"status":"pending"}"#);
    assert!(testkit::resolve_challenge(&e.state, &id, "approved").await);
    assert_eq!(
        get(&e, &status_uri, &s.ticket).await.text(),
        r#"{"status":"approved"}"#
    );

    let lc = r.cookie("rostdav_login").expect("fresh login cookie");
    let both = format!("{}; {lc}", s.ticket);
    let fin = post_form(
        &e,
        "/login/2fa/phone/finish",
        &both,
        &[("csrf", &extract_csrf(&page)), ("id", &id)],
    )
    .await;
    assert_eq!(fin.status, StatusCode::SEE_OTHER, "{}", fin.text());
    assert_eq!(fin.h("location"), "/files");
    let session = fin.cookie("rostdav_session").expect("session cookie");
    assert_eq!(get(&e, "/files", &session).await.status, StatusCode::OK);
    // the ticket cookie is cleared
    assert!(
        fin.cookies()
            .iter()
            .any(|c| c.starts_with("rostdav_2fa=") && c.contains("Max-Age=0"))
    );
    // a second finish gives nothing
    let again = post_form(
        &e,
        "/login/2fa/phone/finish",
        &both,
        &[("csrf", &extract_csrf(&page)), ("id", &id)],
    )
    .await;
    assert!(
        again.cookie("rostdav_session").is_none(),
        "{}",
        again.text()
    );
}

#[tokio::test]
async fn finish_before_approval_opens_no_session() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let r = send_to_phone(&e, &s).await;
    let page = r.text();
    let id = challenge_id_of(&page);
    let lc = r.cookie("rostdav_login").expect("login cookie");
    let fin = post_form(
        &e,
        "/login/2fa/phone/finish",
        &format!("{}; {lc}", s.ticket),
        &[("csrf", &extract_csrf(&page)), ("id", &id)],
    )
    .await;
    assert!(fin.cookie("rostdav_session").is_none());
    assert_ne!(fin.status, StatusCode::SEE_OTHER, "{}", fin.text());
}

#[tokio::test]
async fn a_denied_request_shows_a_message_and_opens_no_session() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let r = send_to_phone(&e, &s).await;
    let page = r.text();
    let id = challenge_id_of(&page);
    assert!(testkit::resolve_challenge(&e.state, &id, "denied").await);
    let lc = r.cookie("rostdav_login").expect("login cookie");
    let fin = post_form(
        &e,
        "/login/2fa/phone/finish",
        &format!("{}; {lc}", s.ticket),
        &[("csrf", &extract_csrf(&page)), ("id", &id)],
    )
    .await;
    assert!(fin.cookie("rostdav_session").is_none());
    assert!(fin.text().contains("denied"), "{}", fin.text());
}

#[tokio::test]
async fn status_of_another_sign_ins_challenge_is_404() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    phone_user(&e, "anna", "dev_a").await;
    let sb = second_step(&e, "bob").await;
    let r = send_to_phone(&e, &sb).await;
    let id = challenge_id_of(&r.text());
    let sa = second_step(&e, "anna").await;
    let st = get(&e, &format!("/login/2fa/phone/status?id={id}"), &sa.ticket).await;
    assert_eq!(st.status, StatusCode::NOT_FOUND);
    let none = get(&e, &format!("/login/2fa/phone/status?id={id}"), "").await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_number_is_on_the_page_and_nowhere_else() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let r = send_to_phone(&e, &s).await;
    let page = r.text();
    let number = between(&page, "<p class=\"phone-number\">", "</p>");
    assert_eq!(number.len(), 2, "{number}");
    let id = challenge_id_of(&page);
    let st = get(&e, &format!("/login/2fa/phone/status?id={id}"), &s.ticket).await;
    assert!(!st.text().contains(&number), "{}", st.text());
    let js = send(&e, "GET", "/static/phone.js", &[], Body::empty()).await;
    assert_eq!(js.status, StatusCode::OK);
}

// ---- Login Flow v2 with the RustMFA phone --------------------------------------------------------

struct FlowStep {
    url: String,
    poll_token: String,
    csrf: String,
    ticket: String,
    html: String,
}

async fn flow_post(e: &Env, url: &str, fields: &[(&str, &str)]) -> Res {
    send(
        e,
        "POST",
        url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", &origin()),
        ],
        Body::from(form(fields)),
    )
    .await
}

/// A started flow whose password step is done: the second-step page of `user`.
async fn flow_second_step(e: &Env, user: &str) -> FlowStep {
    let flow = e
        .state
        .start_login_flow("Nextcloud Android")
        .await
        .expect("flow");
    let url = format!("/login/v2/flow/{}", flow.login_token);
    let page = send(e, "GET", &url, &[], Body::empty()).await;
    let csrf = extract_csrf(&page.text());
    let r = flow_post(
        e,
        &url,
        &[
            ("csrf", &csrf),
            ("user", user),
            ("password", PW),
            ("action", "allow"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    let ticket = between(&html, "name=\"ticket\" value=\"", "\"");
    FlowStep {
        url,
        poll_token: flow.poll_token,
        csrf,
        ticket,
        html,
    }
}

async fn flow_send_to_phone(e: &Env, s: &FlowStep) -> Res {
    flow_post(
        e,
        &s.url,
        &[
            ("csrf", &s.csrf),
            ("ticket", &s.ticket),
            ("action", "phone"),
        ],
    )
    .await
}

async fn flow_finish(e: &Env, s: &FlowStep, id: &str) -> Res {
    flow_post(
        e,
        &s.url,
        &[
            ("csrf", &s.csrf),
            ("ticket", &s.ticket),
            ("id", id),
            ("action", "phone_finish"),
        ],
    )
    .await
}

fn flow_status_url(page: &str) -> String {
    between(page, "data-status-url=\"", "\"").replace("&amp;", "&")
}

#[tokio::test]
async fn flow_with_a_phone_offers_it_and_grants_after_approval() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = flow_second_step(&e, "bob").await;
    assert!(
        s.html.contains("Send to my phone") && s.html.contains("value=\"phone\""),
        "{}",
        s.html
    );
    assert!(
        !s.html.contains("name=\"code\""),
        "no code form without TOTP"
    );
    let r = flow_send_to_phone(&e, &s).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let page = r.text();
    assert!(page.contains("class=\"phone-number\"") && page.contains("/static/phone.js"));
    assert!(
        page.contains(&format!("data-login-url=\"{}\"", s.url)),
        "a run-out sign-in starts the flow page again: {page}"
    );
    let id = challenge_id_of(&page);
    let status_url = flow_status_url(&page);
    let st = send(&e, "GET", &status_url, &[], Body::empty()).await;
    assert_eq!(
        (st.status, st.text()),
        (StatusCode::OK, r#"{"status":"pending"}"#.to_owned())
    );
    assert_eq!(st.h("cache-control"), "no-store");
    assert!(
        e.state
            .poll_login_flow(&s.poll_token)
            .await
            .expect("poll")
            .is_none(),
        "nothing granted before the approval"
    );
    assert!(testkit::resolve_challenge(&e.state, &id, "approved").await);
    let fin = flow_finish(&e, &s, &id).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.text());
    assert!(fin.text().contains("Device connected"));
    let granted = e
        .state
        .poll_login_flow(&s.poll_token)
        .await
        .expect("poll")
        .expect("credentials");
    assert_eq!(granted.login_name, "bob");
    // a second finish is refused and creates nothing
    let again = flow_finish(&e, &s, &id).await;
    assert!(
        !again.text().contains("Device connected"),
        "{}",
        again.text()
    );
}

#[tokio::test]
async fn flow_finish_before_approval_grants_nothing() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = flow_second_step(&e, "bob").await;
    let id = challenge_id_of(&flow_send_to_phone(&e, &s).await.text());
    let fin = flow_finish(&e, &s, &id).await;
    assert!(!fin.text().contains("Device connected"));
    assert!(
        e.state
            .poll_login_flow(&s.poll_token)
            .await
            .expect("poll")
            .is_none()
    );
}

#[tokio::test]
async fn a_denied_flow_request_grants_nothing() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = flow_second_step(&e, "bob").await;
    let id = challenge_id_of(&flow_send_to_phone(&e, &s).await.text());
    assert!(testkit::resolve_challenge(&e.state, &id, "denied").await);
    let fin = flow_finish(&e, &s, &id).await;
    assert!(fin.text().contains("denied"), "{}", fin.text());
    assert!(
        e.state
            .poll_login_flow(&s.poll_token)
            .await
            .expect("poll")
            .is_none()
    );
}

#[tokio::test]
async fn flow_phone_start_needs_the_csrf_value_and_a_genuine_ticket() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = flow_second_step(&e, "bob").await;
    let r = flow_post(
        &e,
        &s.url,
        &[
            ("csrf", "forged"),
            ("ticket", &s.ticket),
            ("action", "phone"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = flow_post(
        &e,
        &s.url,
        &[
            ("csrf", &s.csrf),
            ("ticket", "1.99999999999.deadbeef"),
            ("action", "phone"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert!(
        testkit::pending_challenge_ids(&e.state, "dev_b")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn a_ticket_of_another_flow_cannot_finish_this_one() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let a = flow_second_step(&e, "bob").await;
    let b = flow_second_step(&e, "bob").await;
    let id = challenge_id_of(&flow_send_to_phone(&e, &a).await.text());
    assert!(testkit::resolve_challenge(&e.state, &id, "approved").await);
    // flow B's page with flow A's ticket and challenge
    let r = flow_post(
        &e,
        &b.url,
        &[
            ("csrf", &b.csrf),
            ("ticket", &a.ticket),
            ("id", &id),
            ("action", "phone_finish"),
        ],
    )
    .await;
    assert!(!r.text().contains("Device connected"), "{}", r.text());
    assert!(
        e.state
            .poll_login_flow(&b.poll_token)
            .await
            .expect("poll")
            .is_none()
    );
    // the status of A's challenge under B's address
    let uri = format!("{}/phone-status?ticket={}&id={id}", b.url, a.ticket);
    assert_ne!(
        send(&e, "GET", &uri, &[], Body::empty()).await.status,
        StatusCode::OK
    );
}

// ---- phones in the web interface ------------------------------------------------------------------

async fn enroll_post(e: &Env, cookie: &str, csrf: &str, password: &str) -> Res {
    post_form(
        e,
        "/devices/phones/enroll",
        cookie,
        &[("csrf", csrf), ("password", password)],
    )
    .await
}

#[tokio::test]
async fn enroll_page_asks_for_the_password_and_needs_a_session() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let r = get(&e, "/devices/phones/enroll", &c).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("name=\"password\"") && r.text().contains("/devices/phones/enroll"));
    let r = send(&e, "GET", "/devices/phones/enroll", &[], Body::empty()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.h("location"), "/login");
}

#[tokio::test]
async fn enrolling_needs_the_password_and_csrf() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let r = enroll_post(&e, &c, &csrf, "wrong-password").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert!(!r.text().contains("rustmfa://"));
    let r = enroll_post(&e, &c, "forged", PW).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/devices/phones/enroll",
        "",
        &[("csrf", &csrf), ("password", PW)],
    )
    .await;
    assert_ne!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn enrolling_shows_a_qr_code_once() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let r = enroll_post(&e, &c, &csrf, PW).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.h("cache-control"), "no-store");
    let html = r.text();
    assert!(html.contains("<svg"), "QR code as inline SVG");
    let payload = between(&html, "<code class=\"enroll-payload\">", "</code>");
    assert!(
        payload.starts_with("rustmfa://enroll?server=http%3A%2F%2F"),
        "{payload}"
    );
    let token = payload.split("token=").nth(1).expect("token").to_owned();
    // the token is not on the devices page or in a link
    let devices = get(&e, "/devices", &c).await.text();
    assert!(!devices.contains(&token));
    assert!(!html.contains(&format!("href=\"{token}")));
}

#[tokio::test]
async fn the_qr_code_says_https_behind_a_tls_proxy() {
    // Without `server.public_url` the address comes from the request; a proxy that
    // terminates TLS says so with `X-Forwarded-Proto: https`.
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    let o = origin();
    let r = send(
        &e,
        "POST",
        "/devices/phones/enroll",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &c),
            ("origin", &o),
            ("x-forwarded-proto", "https"),
        ],
        Body::from(form(&[("csrf", &csrf), ("password", PW)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    let payload = between(&html, "<code class=\"enroll-payload\">", "</code>");
    let want = format!("rustmfa://enroll?server=https%3A%2F%2F{HOST}&");
    assert!(payload.starts_with(&want), "{payload}");
}

#[tokio::test]
async fn the_sixth_enrollment_in_fifteen_minutes_is_429() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    for _ in 0..5 {
        assert_eq!(enroll_post(&e, &c, &csrf, PW).await.status, StatusCode::OK);
    }
    let r = enroll_post(&e, &c, &csrf, PW).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    assert!(!r.h("retry-after").is_empty());
}

#[tokio::test]
async fn the_devices_page_lists_only_own_phones() {
    let e = env().await;
    // sign in first: a user with a phone has to approve on it afterwards
    let c = login(&e, "anna").await;
    phone_user(&e, "anna", "dev_a").await;
    phone_user(&e, "bob", "dev_b").await;
    let html = get(&e, "/devices", &c).await.text();
    assert!(
        html.contains("RustMFA") && html.contains("value=\"dev_a\""),
        "{html}"
    );
    assert!(!html.contains("dev_b"));
    assert!(html.contains("/devices/phones/enroll"));
}

#[tokio::test]
async fn revoking_a_phone_ends_its_open_challenges() {
    let e = env().await;
    let c = login(&e, "anna").await;
    phone_user(&e, "anna", "dev_a").await;
    let anna = testkit::user_id(&e.state, "anna").await;
    e.state
        .mfa_create_challenge(
            anna,
            "dev_a",
            "ref_1",
            "Firefox",
            "127.0.0.1".parse().expect("ip"),
        )
        .await
        .expect("challenge");
    assert_eq!(
        testkit::pending_challenge_ids(&e.state, "dev_a")
            .await
            .len(),
        1
    );
    let csrf = page_csrf(&e, &c).await;
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[("csrf", &csrf), ("device_id", "dev_a"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.h("location"), "/devices");
    assert!(
        testkit::pending_challenge_ids(&e.state, "dev_a")
            .await
            .is_empty()
    );
    let html = get(&e, "/devices", &c).await.text();
    assert!(html.contains("Revoked"), "{html}");
}

#[tokio::test]
async fn revoking_needs_csrf_and_cannot_touch_another_users_phone() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let b = login(&e, "bob").await;
    phone_user(&e, "anna", "dev_a").await;
    phone_user(&e, "bob", "dev_b").await;
    let csrf = page_csrf(&e, &c).await;
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[("csrf", "forged"), ("device_id", "dev_a")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[("csrf", &csrf), ("device_id", "dev_b")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    assert!(
        get(&e, "/devices", &b)
            .await
            .text()
            .contains("value=\"dev_b\""),
        "bob's phone is untouched"
    );
}

#[tokio::test]
async fn admin_sees_and_lifts_phone_blocks() {
    let e = env().await;
    let root = login(&e, "root").await;
    let csrf = page_csrf(&e, &root).await;
    let bob = testkit::principal(&e.state, "bob", false).await;
    for _ in 0..5 {
        e.state.mfa_create_enroll_token(&bob).await.expect("token");
    }
    let key = format!("mfa-enroll:{}", bob.user_id);
    let page = get(&e, "/admin/security", &root).await.text();
    assert!(
        page.contains("User (phone enrollment)") && page.contains("<td>bob</td>"),
        "{page}"
    );
    assert!(page.contains(&format!("name=\"key\" value=\"{key}\"")));
    assert!(page.contains("name=\"kind\" value=\"mfa\""));
    // the wrong kind clears nothing
    let r = post_form(
        &e,
        "/admin/security/unlock",
        &root,
        &[("csrf", &csrf), ("key", &key), ("kind", "password")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        get(&e, "/admin/security", &root)
            .await
            .text()
            .contains(&key)
    );
    let r = post_form(
        &e,
        "/admin/security/unlock",
        &root,
        &[("csrf", &csrf), ("key", &key), ("kind", "mfa")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        !get(&e, "/admin/security", &root)
            .await
            .text()
            .contains(&key)
    );
    assert!(e.state.mfa_create_enroll_token(&bob).await.is_ok());
    // a user who is no administrator gets no lockouts page
    let b = login(&e, "bob").await;
    assert_ne!(get(&e, "/admin/security", &b).await.status, StatusCode::OK);
}

#[tokio::test]
async fn enrolling_with_two_factor_on_needs_a_current_code() {
    let e = env().await;
    let (c, secret, _codes) = enable_2fa(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    assert!(
        get(&e, "/devices/phones/enroll", &c)
            .await
            .text()
            .contains("name=\"code\"")
    );
    let r = enroll_post(&e, &c, &csrf, PW).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert!(!r.text().contains("rustmfa://"));
    let r = post_form(
        &e,
        "/devices/phones/enroll",
        &c,
        &[
            ("csrf", &csrf),
            ("password", PW),
            ("code", &totp_now(&secret, 1)),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("rustmfa://enroll"));
    // without TOTP the page has no code field
    let b = login(&e, "bob").await;
    assert!(
        !get(&e, "/devices/phones/enroll", &b)
            .await
            .text()
            .contains("name=\"code\"")
    );
}

#[tokio::test]
async fn revoking_the_only_factor_asks_for_the_password() {
    let e = env().await;
    let c = login(&e, "anna").await;
    phone_user(&e, "anna", "dev_a").await;
    let csrf = page_csrf(&e, &c).await;
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[("csrf", &csrf), ("device_id", "dev_a")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    assert!(
        html.contains("name=\"password\"") && html.contains("value=\"dev_a\""),
        "{html}"
    );
    assert!(
        get(&e, "/devices", &c)
            .await
            .text()
            .contains("value=\"dev_a\""),
        "still active"
    );
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[
            ("csrf", &csrf),
            ("device_id", "dev_a"),
            ("password", "wrong-password"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = post_form(
        &e,
        "/devices/phones/revoke",
        &c,
        &[("csrf", &csrf), ("device_id", "dev_a"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(get(&e, "/devices", &c).await.text().contains("Revoked"));
}

#[tokio::test]
async fn reloading_the_flow_number_page_does_not_start_a_second_approval() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = flow_second_step(&e, "bob").await;
    let first = challenge_id_of(&flow_send_to_phone(&e, &s).await.text());
    // F5 on the result of the POST sends the same form again
    let again = challenge_id_of(&flow_send_to_phone(&e, &s).await.text());
    assert_eq!(first, again);
    assert_eq!(
        testkit::pending_challenge_ids(&e.state, "dev_b")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn pressing_send_twice_in_the_browser_does_not_start_a_second_approval() {
    let e = env().await;
    phone_user(&e, "bob", "dev_b").await;
    let s = second_step(&e, "bob").await;
    let first = challenge_id_of(&send_to_phone(&e, &s).await.text());
    let again = challenge_id_of(&send_to_phone(&e, &s).await.text());
    assert_eq!(first, again);
    assert_eq!(
        testkit::pending_challenge_ids(&e.state, "dev_b")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn a_second_sign_in_tab_does_not_break_the_first_tabs_form() {
    let e = env().await;
    let first = send(&e, "GET", "/login", &[], Body::empty()).await;
    let lc = first.cookie("rostdav_login").expect("login cookie");
    let csrf = extract_csrf(&first.text());
    // the second tab sends the browser's cookie and may set a new one, which the browser keeps
    let second = get(&e, "/login", &lc).await;
    assert_eq!(second.status, StatusCode::OK);
    let jar = second.cookie("rostdav_login").unwrap_or(lc);
    let r = post_form(
        &e,
        "/login",
        &jar,
        &[("csrf", &csrf), ("user", "anna"), ("password", PW)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
}

#[tokio::test]
async fn the_sign_in_approval_limit_comes_from_the_configuration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().join("data");
    cfg.mfa.challenge_limit = 7;
    cfg.mfa.challenge_limit_minutes = 3;
    let state = rostdav::build_state(&cfg).await.expect("state");
    let m = state.mfa_cfg();
    assert_eq!((m.challenge_limit, m.challenge_limit_window_secs), (7, 180));
}

#[tokio::test]
async fn rename_and_move_through_pages_and_the_api() {
    let e = env().await;
    let c = login(&e, "anna").await;
    let csrf = page_csrf(&e, &c).await;
    for d in ["Docs", "Archive"] {
        let r = post_form(
            &e,
            "/action/mkdir",
            &c,
            &[("csrf", &csrf), ("dir", ""), ("name", d)],
        )
        .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let r = upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Docs"),
            ("file", Some("a.txt"), "aaa"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // the rows carry what move.js needs, and the row menu links to the pages
    let list = get(&e, "/files/Docs", &c).await.text();
    assert!(list.contains("data-path=\"Docs/a.txt\""), "{list}");
    assert!(list.contains("draggable=\"true\""));
    assert!(list.contains("/action/rename?path=Docs%2Fa.txt"));
    assert!(list.contains("/static/move.js"));

    // rename: form page, then post
    let q = get(&e, "/action/rename?path=Docs%2Fa.txt", &c).await;
    assert_eq!(q.status, StatusCode::OK);
    assert!(q.text().contains("Rename “a.txt”"));
    let r = post_form(
        &e,
        "/action/rename",
        &c,
        &[("csrf", &csrf), ("path", "Docs/a.txt"), ("name", " b.txt ")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.h("location"), "/files/Docs");
    assert_eq!(get(&e, "/download/Docs/b.txt", &c).await.body, b"aaa");
    assert_eq!(
        get(&e, "/download/Docs/a.txt", &c).await.status,
        StatusCode::NOT_FOUND
    );
    // a name the rules refuse
    let r = post_form(
        &e,
        "/action/rename",
        &c,
        &[("csrf", &csrf), ("path", "Docs/b.txt"), ("name", "a/b")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // move: the picker lists folders and offers "Move here"
    let q = get(&e, "/action/move?path=Docs%2Fb.txt&dest=", &c).await;
    assert_eq!(q.status, StatusCode::OK);
    let html = q.text();
    assert!(html.contains("Move “b.txt”"));
    assert!(html.contains("Archive"));
    let r = post_form(
        &e,
        "/action/move",
        &c,
        &[("csrf", &csrf), ("path", "Docs/b.txt"), ("dest", "Archive")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.h("location"), "/files/Archive");
    assert_eq!(get(&e, "/download/Archive/b.txt", &c).await.body, b"aaa");

    // the API: needs the token, moves into a folder, answers 409 "exists" for a taken name
    let body = r#"{"from":"Archive/b.txt","to":"Docs"}"#;
    assert_eq!(
        json_post(&e, "/web/move", &c, None, body).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        json_post(&e, "/web/move", &c, Some(&csrf), body)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(get(&e, "/download/Docs/b.txt", &c).await.body, b"aaa");
    let r = upload(
        &e,
        &c,
        &[
            ("csrf", None, &csrf),
            ("dir", None, "Archive"),
            ("file", Some("b.txt"), "new"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = json_post(
        &e,
        "/web/move",
        &c,
        Some(&csrf),
        r#"{"from":"Docs/b.txt","to":"Archive"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.text().contains("exists"));
    assert_eq!(get(&e, "/download/Docs/b.txt", &c).await.body, b"aaa");

    // the form asks before it replaces, and replaces only when told to
    let r = post_form(
        &e,
        "/action/move",
        &c,
        &[("csrf", &csrf), ("path", "Docs/b.txt"), ("dest", "Archive")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("Replace “b.txt”?"));
    assert_eq!(get(&e, "/download/Archive/b.txt", &c).await.body, b"new");
    let r = post_form(
        &e,
        "/action/move",
        &c,
        &[
            ("csrf", &csrf),
            ("path", "Docs/b.txt"),
            ("dest", "Archive"),
            ("overwrite", "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(get(&e, "/download/Archive/b.txt", &c).await.body, b"aaa");

    // a folder cannot go into itself
    let r = json_post(
        &e,
        "/web/move",
        &c,
        Some(&csrf),
        r#"{"from":"Docs","to":"Docs"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // another user cannot reach it
    let cb = login(&e, "bob").await;
    let r = json_post(
        &e,
        "/web/move",
        &cb,
        Some(&page_csrf(&e, &cb).await),
        r#"{"from":"Archive/b.txt","to":""}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
