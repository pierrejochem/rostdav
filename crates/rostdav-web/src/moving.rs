//! Rename and move (ADR 0006): form pages that work without scripts, and
//! `POST /web/move` for drag and drop (`move.js`).
//!
//! Both go through `AppState::move_to`, which keeps the node (shares, versions and
//! favorites stay) and refuses moves between shares or accounts. A name that is taken
//! is never replaced silently: replacing deletes the target for good, so the pages ask
//! first and the API answers 409 `{"error":"exists"}`.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use rostdav_app::AppState;
use rostdav_core::{Error, LogicalPath, Name};
use rostdav_meta::NodeKind;
use serde::Deserialize;
use serde_json::json;

use crate::i18n::{t, tf};
use crate::layout::{self, esc};
use crate::pages::{back_to, error_response_to, parse_plain, plain, url_of};
use crate::session::Authed;
use crate::webupload::{api_error, csrf_ok, forbidden, json_response};

fn page(a: &Authed, title: &str, body: &str) -> Response {
    layout::app(StatusCode::OK, title, &a.chrome(), "files", &a.csrf, body)
}

fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
        esc(value)
    )
}

/// The folder a path lives in, and its own name; the root has neither.
fn split(path: &LogicalPath) -> Result<(LogicalPath, Name), Error> {
    path.split_last()
        .map(|(dir, name)| (dir, name.clone()))
        .ok_or(Error::BadRequest("root"))
}

/// The confirmation that comes before a replace: it deletes the target for good.
fn confirm_replace(
    a: &Authed,
    action: &str,
    fields: &[(&str, &str)],
    name: &str,
    back: &str,
) -> Response {
    let hidden_fields: String = fields.iter().map(|(k, v)| hidden(k, v)).collect();
    let body = format!(
        "<h1>{}</h1><p class=\"notice\" role=\"alert\">{}</p>\
         <form method=\"post\" action=\"{action}\" class=\"inline\">{}{hidden_fields}{}\
         <button class=\"danger\" type=\"submit\">{}</button><a class=\"button\" href=\"{}\">{}</a></form>",
        esc(&tf(a.lang, "Replace “{0}”?", &[name])),
        esc(&t(
            a.lang,
            "An item with that name is already there. Replacing it deletes it permanently, without the trash."
        )),
        hidden("csrf", &a.csrf),
        hidden("overwrite", "1"),
        esc(&t(a.lang, "Replace")),
        esc(back),
        esc(&t(a.lang, "Cancel")),
    );
    page(a, "Replace", &body)
}

#[derive(Deserialize)]
pub struct PathQuery {
    path: String,
    /// Folder shown in the picker (move only); default: the folder the item is in.
    #[serde(default)]
    dest: Option<String>,
}

pub async fn rename_page(a: Authed, Query(q): Query<PathQuery>) -> Response {
    let res = parse_plain(&q.path).and_then(|p| split(&p).map(|(dir, name)| (p, dir, name)));
    let (path, dir, name) = match res {
        Ok(x) => x,
        Err(e) => return error_response_to(&a, &e, "/files", "files"),
    };
    let body = format!(
        "<h1>{}</h1><form method=\"post\" action=\"/action/rename\" class=\"inline\">{}{}\
         <label>{}<input type=\"text\" name=\"name\" value=\"{}\" required autofocus></label>\
         <button class=\"primary\" type=\"submit\">{}</button><a class=\"button\" href=\"{}\">{}</a></form>",
        esc(&tf(a.lang, "Rename “{0}”", &[name.as_str()])),
        hidden("csrf", &a.csrf),
        hidden("path", &plain(&path)),
        esc(&t(a.lang, "New name")),
        esc(name.as_str()),
        esc(&t(a.lang, "Rename")),
        esc(&back_to(&dir)),
        esc(&t(a.lang, "Cancel")),
    );
    page(&a, "Rename", &body)
}

#[derive(Deserialize)]
pub struct RenameForm {
    csrf: String,
    path: String,
    name: String,
    #[serde(default)]
    overwrite: Option<String>,
}

pub async fn rename(
    State(state): State<AppState>,
    a: Authed,
    Form(f): Form<RenameForm>,
) -> Response {
    if state.web_check_csrf(a.session.id, &f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let parsed = parse_plain(&f.path).and_then(|p| split(&p).map(|(dir, _)| (p, dir)));
    let (path, dir) = match parsed {
        Ok(x) => x,
        Err(e) => return error_response_to(&a, &e, "/files", "files"),
    };
    let back = back_to(&dir);
    let new_name = f.name.trim();
    let res = async {
        let target = dir.join(&Name::parse(new_name)?);
        state
            .move_to(&a.session.principal, &path, &target, f.overwrite.is_some())
            .await
    }
    .await;
    match res {
        Ok(_) => Redirect::to(&back).into_response(),
        Err(Error::PreconditionFailed) => confirm_replace(
            &a,
            "/action/rename",
            &[("path", &f.path), ("name", new_name)],
            new_name,
            &back,
        ),
        Err(e) => error_response_to(&a, &e, &back, "files"),
    }
}

/// The folder picker: sub-folders of `dest`, a link up, and "Move here".
pub async fn move_page(
    State(state): State<AppState>,
    a: Authed,
    Query(q): Query<PathQuery>,
) -> Response {
    let lang = a.lang;
    let parsed = parse_plain(&q.path).and_then(|p| {
        let (dir, name) = split(&p)?;
        let dest = match &q.dest {
            Some(d) => parse_plain(d)?,
            None => dir,
        };
        Ok((p, name, dest))
    });
    let (path, name, dest) = match parsed {
        Ok(x) => x,
        Err(e) => return error_response_to(&a, &e, "/files", "files"),
    };
    let list = match state.list(&a.session.principal, &dest).await {
        Ok(l) => l,
        Err(e) => return error_response_to(&a, &e, &back_to(&dest), "files"),
    };
    let link = |to: &LogicalPath| {
        format!(
            "/action/move?path={}&dest={}",
            layout::enc(&plain(&path)),
            layout::enc(&plain(to))
        )
    };
    let mut items = String::new();
    if let Some((up, _)) = dest.split_last() {
        items.push_str(&format!(
            "<li><a href=\"{}\">↑ {}</a></li>",
            esc(&link(&up)),
            esc(&t(lang, "Up one folder"))
        ));
    }
    let mut folders: Vec<_> = list
        .children
        .iter()
        .filter(|n| n.kind == NodeKind::Dir)
        .filter_map(|n| Name::parse(&n.name).ok())
        .map(|n| dest.join(&n))
        // a folder cannot go into itself or below itself
        .filter(|p| *p != path)
        .collect();
    folders.sort_by_key(|p| plain(p).to_lowercase());
    for f in &folders {
        let label = f.segments().last().map_or("", Name::as_str);
        items.push_str(&format!(
            "<li><a href=\"{}\">{}</a></li>",
            esc(&link(f)),
            esc(label)
        ));
    }
    if folders.is_empty() {
        items.push_str(&format!(
            "<li class=\"muted\">{}</li>",
            esc(&t(lang, "No folders here."))
        ));
    }
    let here = if dest.is_root() {
        t(lang, "All files")
    } else {
        plain(&dest)
    };
    let body = format!(
        "<h1>{}</h1><p class=\"muted\">{}</p><ul class=\"picker\">{items}</ul>\
         <form method=\"post\" action=\"/action/move\" class=\"inline\">{}{}{}\
         <button class=\"primary\" type=\"submit\">{}</button><a class=\"button\" href=\"{}\">{}</a></form>",
        esc(&tf(lang, "Move “{0}”", &[name.as_str()])),
        esc(&tf(lang, "Destination: {0}", &[&here])),
        hidden("csrf", &a.csrf),
        hidden("path", &plain(&path)),
        hidden("dest", &plain(&dest)),
        esc(&t(lang, "Move here")),
        esc(&url_of(
            "/files",
            &path.split_last().map_or_else(LogicalPath::root, |(d, _)| d)
        )),
        esc(&t(lang, "Cancel")),
    );
    page(&a, "Move to", &body)
}

#[derive(Deserialize)]
pub struct MoveForm {
    csrf: String,
    path: String,
    dest: String,
    #[serde(default)]
    overwrite: Option<String>,
}

pub async fn move_submit(
    State(state): State<AppState>,
    a: Authed,
    Form(f): Form<MoveForm>,
) -> Response {
    if state.web_check_csrf(a.session.id, &f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let parsed = parse_plain(&f.path).and_then(|p| {
        let (_, name) = split(&p)?;
        Ok((p, name, parse_plain(&f.dest)?))
    });
    let (path, name, dest) = match parsed {
        Ok(x) => x,
        Err(e) => return error_response_to(&a, &e, "/files", "files"),
    };
    let back = back_to(&dest);
    let res = state
        .move_to(
            &a.session.principal,
            &path,
            &dest.join(&name),
            f.overwrite.is_some(),
        )
        .await;
    match res {
        Ok(_) => Redirect::to(&back).into_response(),
        Err(Error::PreconditionFailed) => confirm_replace(
            &a,
            "/action/move",
            &[("path", &f.path), ("dest", &f.dest)],
            name.as_str(),
            &back,
        ),
        Err(e) => error_response_to(&a, &e, &back, "files"),
    }
}

#[derive(Deserialize)]
pub struct MoveBody {
    /// The item to move, below the user's root (`a/b.txt`).
    from: String,
    /// The folder it goes into.
    to: String,
}

/// `POST /web/move`: moves an item into a folder (drag and drop). 409 `exists` when
/// the folder holds an item of that name; the page then offers the replace step.
pub async fn api_move(
    State(state): State<AppState>,
    a: Authed,
    headers: HeaderMap,
    Json(b): Json<MoveBody>,
) -> Response {
    if !csrf_ok(&state, &a, &headers) {
        return forbidden();
    }
    let res = async {
        let from = parse_plain(&b.from)?;
        let (_, name) = split(&from)?;
        let dest = parse_plain(&b.to)?.join(&name);
        state
            .move_to(&a.session.principal, &from, &dest, false)
            .await
    }
    .await;
    match res {
        Ok(_) => json_response(StatusCode::OK, &json!({})),
        Err(e) => api_error(&e),
    }
}
