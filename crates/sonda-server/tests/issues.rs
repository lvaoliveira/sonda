//! The issues API: filtering, pagination, facets, an issue with its code,
//! and triage with its authorization and audit trail. Database tests skip
//! without SONDA_TEST_DATABASE_URL (see server.rs).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{
    PASSWORD, TOKEN, TestDb, create_user, sign_in, state, state_with, upload, upload_json,
};
use serde_json::{Value, json};
use sonda_server::{db, http};
use tower::ServiceExt;

async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookie,
    )
}

async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value) {
    let (status, body, _) = send(app, Request::get(path).body(Body::empty()).unwrap()).await;
    (status, body)
}

fn patch(id: i64, body: Value, auth: &[(&str, &str)]) -> Request<Body> {
    let mut r = Request::patch(format!("/api/issues/{id}"))
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in auth {
        r = r.header(*k, *v);
    }
    r.body(Body::from(body.to_string())).unwrap()
}

/// A project with three issues: two in src/ (minor js/no-var, critical
/// js/no-eval) and one in lib/ (critical py/no-eval).
async fn seeded() -> Option<(TestDb, tempfile::TempDir)> {
    let db = TestDb::new().await?;
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = [
        ("src/a.js", "var x = 1;\neval(x);\n"),
        ("lib/b.py", "eval(input())\n"),
    ];
    let (status, _) = upload(&db, &upload_json(dir.path(), &files, "main")).await;
    assert_eq!(status, StatusCode::CREATED);
    Some((db, dir))
}

fn rules(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["rule"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_list_filters_paginates_and_counts_facets() {
    let Some((db, dir)) = seeded().await else {
        return;
    };
    let app = http::router(state(db.pool.clone()), None);

    let (status, all) = get(&app, "/api/issues").await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(all["total"], 3);
    // Most severe first, then by project, path and line.
    assert_eq!(rules(&all), ["py/no-eval", "js/no-eval", "js/no-var"]);
    let first = &all["items"][0];
    assert_eq!(first["component"], "lib");
    assert_eq!(first["file"], "lib/b.py");
    assert_eq!(first["language"], "python");
    assert_eq!(first["status"], "open");
    assert!(first["key"].as_str().unwrap().len() == 32);
    assert!(first["detectedAt"].as_str().unwrap().ends_with('Z'));
    assert_eq!(all["facets"]["component"], json!({ "lib": 1, "src": 2 }));
    assert_eq!(
        all["facets"]["severity"],
        json!({ "critical": 2, "minor": 1 })
    );

    assert_eq!(all["facets"]["project"], json!({ "payments": 3 }));
    // The navigation's counts: open issues, and the vulnerabilities among them.
    let vulnerabilities = all["facets"]["category"]["vulnerability"]
        .as_i64()
        .unwrap_or(0);
    let (status, counts) = get(&app, "/api/issues/counts").await;
    assert_eq!(status, StatusCode::OK, "{counts}");
    assert_eq!(
        counts,
        json!({ "open": 3, "vulnerabilities": vulnerabilities })
    );
    // So does the project: another project's page still lists them all.
    let (_, other) = get(&app, "/api/issues?project=nope").await;
    assert_eq!(other["total"], 0);
    assert_eq!(other["facets"]["project"], all["facets"]["project"]);

    // A facet's own selection does not zero out its other values.
    let (_, critical) = get(&app, "/api/issues?severity=critical").await;
    assert_eq!(critical["total"], 2);
    assert_eq!(critical["facets"]["severity"], all["facets"]["severity"]);
    assert_eq!(
        critical["facets"]["component"],
        json!({ "lib": 1, "src": 1 })
    );

    let (_, page) = get(&app, "/api/issues?limit=1&offset=1").await;
    assert_eq!(
        (page["total"].clone(), rules(&page)),
        (json!(3), vec!["js/no-eval"])
    );
    let (_, by_file) = get(&app, "/api/issues?file=b.py&component=lib,src").await;
    assert_eq!(rules(&by_file), ["py/no-eval"]);

    // Languages, as sonda names them; a facet like the others.
    assert_eq!(
        all["facets"]["language"],
        json!({ "javascript": 2, "python": 1 })
    );
    let (_, python) = get(&app, "/api/issues?language=python").await;
    assert_eq!(rules(&python), ["py/no-eval"]);
    assert_eq!(python["facets"]["language"], all["facets"]["language"]);
    let (_, second_js) = get(&app, "/api/issues?language=javascript&limit=1&offset=1").await;
    assert_eq!(rules(&second_js), ["js/no-var"]);

    // Rules too, with their names, so the page can say what each one is.
    assert_eq!(
        all["facets"]["rule"],
        json!({ "js/no-eval": 1, "js/no-var": 1, "py/no-eval": 1 })
    );
    for id in ["js/no-eval", "js/no-var", "py/no-eval"] {
        let name = sonda_core::rules::find(id).unwrap().name;
        assert_eq!(all["ruleNames"][id], name, "{id}");
    }
    let (_, no_var) = get(&app, "/api/issues?rule=js/no-var").await;
    assert_eq!(rules(&no_var), ["js/no-var"]);
    assert_eq!(no_var["facets"]["rule"], all["facets"]["rule"]);
    assert_eq!(no_var["facets"]["language"], json!({ "javascript": 1 }));
    let (_, evals) = get(&app, "/api/issues?rule=js/no-eval,py/no-eval").await;
    assert_eq!(rules(&evals), ["py/no-eval", "js/no-eval"]);

    // Fixed issues are a status like any other.
    let fixed_eval = [
        ("src/a.js", "var x = 1;\n"),
        ("lib/b.py", "eval(input())\n"),
    ];
    upload(&db, &upload_json(dir.path(), &fixed_eval, "main")).await;
    let (_, fixed) = get(&app, "/api/issues?status=fixed").await;
    assert_eq!(rules(&fixed), ["js/no-eval"]);
    assert_eq!(fixed["items"][0]["status"], "fixed");

    // Other branches only when asked for.
    upload(
        &db,
        &upload_json(dir.path(), &[("src/c.js", "var y;\n")], "feature"),
    )
    .await;
    assert_eq!(get(&app, "/api/issues?status=open").await.1["total"], 2);
    let (_, feature) = get(&app, "/api/issues?project=payments&branch=feature").await;
    assert_eq!(feature["total"], 3);

    // Mistakes are errors, not empty results.
    for bad in [
        "severity=fatal",
        "status=closed",
        "limit=500",
        "offset=-1",
        "colour=red",
        "language=Python",
        "rule=js/no-such-rule",
    ] {
        let (status, _) = get(&app, &format!("/api/issues?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

/// A newer CLI's upload, with a file in a language this server doesn't
/// read: stored with a warning, its code shown plain.
#[tokio::test]
async fn a_language_this_server_does_not_know_is_stored_with_a_warning() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut body = upload_json(dir.path(), &[("src/a.js", "var x = 1;\n")], "main");
    body["report"]["files"][0]["language"] = "cobol".into();
    let (status, summary) = upload(&db, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{summary}");
    let app = http::router(state(db.pool.clone()), None);

    let id = summary["analysis_id"].as_i64().unwrap();
    let (_, analysis) = get(&app, &format!("/api/analyses/{id}")).await;
    let warnings = analysis["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .unwrap()
            .starts_with("1 file in cobol, which this sonda server")),
        "{warnings:?}"
    );

    let (status, cobol) = get(&app, "/api/issues?language=cobol").await;
    assert_eq!(status, StatusCode::OK, "{cobol}");
    assert_eq!(cobol["total"], 1);
    let issue_id = cobol["items"][0]["id"].as_i64().unwrap();
    let (_, issue) = get(&app, &format!("/api/issues/{issue_id}")).await;
    assert_eq!(
        issue["code"][0]["tokens"],
        json!([{ "text": "var x = 1;", "role": "plain" }])
    );
}

#[tokio::test]
async fn an_issue_comes_with_highlighted_code_and_its_rule() {
    let Some((db, _dir)) = seeded().await else {
        return;
    };
    let app = http::router(state(db.pool.clone()), None);
    let (_, all) = get(&app, "/api/issues?file=a.js&severity=minor").await;
    let id = all["items"][0]["id"].as_i64().unwrap();

    let (status, issue) = get(&app, &format!("/api/issues/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{issue}");
    assert_eq!(issue["rule"], "js/no-var");
    assert!(issue["ruleName"].is_string() && issue["noncompliant"].is_string());
    let line1 = &issue["code"][0];
    assert_eq!(line1["number"], 1);
    let text: String = line1["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["text"].as_str().unwrap())
        .collect();
    assert_eq!(text, "var x = 1;");
    assert_eq!(
        line1["tokens"][0],
        json!({ "text": "var", "role": "keyword" })
    );
    assert_eq!(issue["history"], json!([]));

    assert_eq!(
        get(&app, "/api/issues/999999").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, "/api/issues/abc").await.0,
        StatusCode::BAD_REQUEST
    );
}

/// A taint finding's path (ADR-0027) is stored with the issue, replaced by
/// each analysis, and served with each step's line of code.
#[tokio::test]
async fn a_taint_findings_path_is_stored_and_served_with_its_code() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let controller = |query: &str| {
        format!(
            "using Microsoft.AspNetCore.Mvc;\nusing Microsoft.Data.SqlClient;\n\
             public class Orders : ControllerBase {{\n\
             public void Get(string id, SqlConnection c) {{\n\
             {query}\n\
             var cmd = new SqlCommand(q, c);\n}}\n}}\n"
        )
    };
    let first = controller("var q = \"SELECT * FROM o WHERE id = \" + id;");
    let body = upload_json(dir.path(), &[("Orders.cs", &first)], "main");
    assert_eq!(upload(&db, &body).await.0, StatusCode::CREATED);
    let app = http::router(state(db.pool.clone()), None);
    let (_, all) = get(&app, "/api/issues?file=Orders.cs").await;
    let by_rule = |page: &Value, rule: &str| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["rule"] == rule)
            .and_then(|i| i["id"].as_i64())
    };
    let id = by_rule(&all, "cs/sql-injection").expect("the injection is stored");

    let (status, issue) = get(&app, &format!("/api/issues/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{issue}");
    let steps: Vec<(&str, i64)> = issue["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["message"].as_str().unwrap(), s["line"].as_i64().unwrap()))
        .collect();
    assert_eq!(
        steps,
        [
            ("request parameter `id`", 4),
            ("concatenated into `q`", 5),
            ("passed to `SqlCommand`", 6)
        ]
    );
    let code: String = issue["flow"][1]["code"]["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["text"].as_str().unwrap())
        .collect();
    assert_eq!(code, "var q = \"SELECT * FROM o WHERE id = \" + id;");

    // The next analysis's path replaces it: here, through interpolation.
    let second = controller("var q = $\"SELECT * FROM o WHERE id = {id}\";");
    let body = upload_json(dir.path(), &[("Orders.cs", &second)], "main");
    upload(&db, &body).await;
    let (_, issue) = get(&app, &format!("/api/issues/{id}")).await;
    assert_eq!(issue["flow"].as_array().unwrap().len(), 3, "{issue}");

    // Other issues have an empty path.
    let other = by_rule(&all, "cs/unused-local-variable").unwrap();
    let (_, issue) = get(&app, &format!("/api/issues/{other}")).await;
    assert_eq!(issue["flow"], json!([]));

    // A malformed path is refused with the upload.
    let mut bad = upload_json(dir.path(), &[("Orders.cs", &first)], "main");
    let flagged = bad["report"]["issues"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["rule"] == "cs/sql-injection")
        .unwrap();
    flagged["flow"][0]["line"] = json!(0);
    let (status, answer) = upload(&db, &bad).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer["error"].as_str().unwrap().contains("malformed flow"));
}

/// A path through two files (ADR-0027, T4): each step in the other file
/// names it, with its line of code from that file; a step in a file the
/// report doesn't have is refused.
#[tokio::test]
async fn a_path_through_other_files_is_served_with_their_code() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let routes = "const { findUser } = require('./users');\n\
                  app.get('/u', (req, res) => {\n  findUser(req.query.id);\n});\n";
    let users = "exports.findUser = (id) => {\n  return db.query('SELECT * FROM u WHERE id = ' + id);\n};\n";
    let files = [("src/routes.js", routes), ("src/users.js", users)];
    let body = upload_json(dir.path(), &files, "main");
    assert_eq!(upload(&db, &body).await.0, StatusCode::CREATED);
    let app = http::router(state(db.pool.clone()), None);
    let (_, page) = get(&app, "/api/issues?file=src/users.js").await;
    let id = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rule"] == "js/sql-injection")
        .and_then(|i| i["id"].as_i64())
        .expect("the injection is stored");
    let (status, issue) = get(&app, &format!("/api/issues/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{issue}");
    let steps: Vec<(Option<&str>, &str)> = issue["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["path"].as_str(), s["message"].as_str().unwrap()))
        .collect();
    assert_eq!(
        steps,
        [
            (Some("src/routes.js"), "the request's `query`"),
            (Some("src/routes.js"), "passed to `findUser`"),
            (None, "`findUser`'s parameter `id`"),
            (None, "passed to `query`"),
        ]
    );
    let code = |step: usize| -> String {
        issue["flow"][step]["code"]["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["text"].as_str().unwrap())
            .collect()
    };
    assert_eq!(code(0), "  findUser(req.query.id);");
    assert_eq!(
        code(3),
        "  return db.query('SELECT * FROM u WHERE id = ' + id);"
    );

    let mut bad = upload_json(dir.path(), &files, "main");
    let flagged = bad["report"]["issues"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["rule"] == "js/sql-injection")
        .unwrap();
    flagged["flow"][0]["path"] = json!("src/elsewhere.js");
    let (status, answer) = upload(&db, &bad).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .contains("not in the report"),
        "{answer}"
    );
}

#[tokio::test]
async fn triage_needs_authorization_and_is_audited() {
    let Some((db, _dir)) = seeded().await else {
        return;
    };
    let app = http::router(state_with(db.pool.clone(), true), None);
    let bearer = format!("Bearer {TOKEN}");
    let id: i64 = sqlx::query_scalar("SELECT id FROM issues WHERE rule = 'js/no-var'")
        .fetch_one(&db.pool)
        .await
        .unwrap();

    let confirm = json!({ "status": "confirmed" });
    assert_eq!(
        send(&app, patch(id, confirm.clone(), &[])).await.0,
        StatusCode::UNAUTHORIZED
    );

    create_user(&db, "ann", "member").await;
    let session = sign_in(&app, "ann", PASSWORD).await.unwrap();
    // A session alone, as a cross-site form would send it, changes nothing.
    let (status, body, _) = send(&app, patch(id, confirm.clone(), &[("cookie", &session)])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let csrf = [("cookie", session.as_str()), ("sonda-csrf", "1")];
    let (status, issue, _) = send(&app, patch(id, confirm, &csrf)).await;
    assert_eq!(status, StatusCode::OK, "{issue}");
    assert_eq!(issue["status"], "confirmed");

    let (_, issue, _) = send(
        &app,
        patch(
            id,
            json!({ "assignee": "alice" }),
            &[("authorization", &bearer)],
        ),
    )
    .await;
    assert_eq!(issue["assignee"], "alice");
    let (status, _, _) = send(&app, patch(id, json!({ "status": "fixed" }), &csrf)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _) = send(&app, patch(id, json!({ "priority": 1 }), &csrf)).await;
    assert!(status.is_client_error());
    // Setting the same value again records nothing.
    send(&app, patch(id, json!({ "status": "confirmed" }), &csrf)).await;
    let (_, issue, _) = send(&app, patch(id, json!({ "assignee": "" }), &csrf)).await;
    assert_eq!(issue["assignee"], Value::Null);

    // Each change records who made it: a user, or the API token.
    let history: Vec<(String, String, Option<String>, Option<String>)> = issue["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert!(e["at"].as_str().unwrap().ends_with('Z'));
            (
                e["actor"].as_str().unwrap().to_string(),
                e["field"].as_str().unwrap().to_string(),
                e["oldValue"].as_str().map(String::from),
                e["newValue"].as_str().map(String::from),
            )
        })
        .collect();
    let s = |v: &str| Some(v.to_string());
    assert_eq!(
        history,
        [
            ("ann".into(), "status".into(), s("open"), s("confirmed")),
            ("api-token".into(), "assignee".into(), None, s("alice")),
            ("ann".into(), "assignee".into(), s("alice"), None),
        ]
    );
    assert_eq!(
        send(&app, patch(999999, json!({}), &csrf)).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn issues_come_as_a_prompt_for_an_ai_assistant() {
    let Some((db, _dir)) = seeded().await else {
        return;
    };
    let app = http::router(state(db.pool.clone()), None);

    let (status, all) = common::get(app.clone(), "/api/issues/prompt?project=payments").await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert!(
        all.starts_with("# Fix 3 sonda issues in payments\n"),
        "{all}"
    );
    for part in [
        "## `lib/b.py`",
        "## `src/a.js`",
        "### `py/no-eval`: ",
        "## The rules",
    ] {
        assert!(all.contains(part), "{part:?} not in\n{all}");
    }
    // The code around each issue, its line marked.
    assert!(all.contains("> 1 | eval(input())"), "{all}");

    // The list's filters, and its new `ids`, choose the issues.
    let (_, list) = get(&app, "/api/issues?project=payments&severity=critical").await;
    let first = list["items"][0]["id"].as_i64().unwrap();
    let (_, by_id) = get(&app, &format!("/api/issues?ids={first}")).await;
    assert_eq!(by_id["total"], 1);
    let (_, one) = common::get(app.clone(), &format!("/api/issues/prompt?ids={first}")).await;
    assert!(
        one.starts_with("# Fix 1 sonda issue in payments\n"),
        "{one}"
    );
    let (_, one_rule) = common::get(
        app.clone(),
        "/api/issues/prompt?project=payments&rule=js/no-var",
    )
    .await;
    assert!(
        one_rule.starts_with("# Fix 1 sonda issue in payments\n")
            && one_rule.contains("`js/no-var`"),
        "{one_rule}"
    );
    let (_, few) = common::get(app.clone(), "/api/issues/prompt?project=payments&limit=1").await;
    assert!(
        few.contains("These are 1 of the 3 issues that match"),
        "{few}"
    );

    for bad in ["/api/issues/prompt?limit=51", "/api/issues?ids=1,two"] {
        assert_eq!(
            common::get(app.clone(), bad).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}
