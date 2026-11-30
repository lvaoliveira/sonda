//! The `project_off_rules` view (migration 0030), which queries join, says
//! yes to exactly the pairs `rule_off()` (migration 0020) does. Database
//! tests skip without SONDA_TEST_DATABASE_URL (see server.rs).

mod common;

use common::TestDb;
use sonda_server::db;

/// Every combination of a project's own setting (none, on, off) with its
/// profile's (none, on, off), on the default profile and on a chosen one.
#[tokio::test]
async fn the_view_lists_the_pairs_rule_off_says_yes_to() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let pool = &db.pool;
    let chosen: i64 = sqlx::query_scalar(
        "INSERT INTO rule_profiles (name, changed_by) VALUES ('strict', 'test') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let default: i64 = sqlx::query_scalar("SELECT id FROM rule_profiles WHERE is_default")
        .fetch_one(pool)
        .await
        .unwrap();
    // on-default uses the default profile; on-chosen the strict one.
    let on_default: i64 = sqlx::query_scalar(
        "INSERT INTO projects (key, main_branch) VALUES ('on-default', 'main') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let on_chosen: i64 = sqlx::query_scalar(
        "INSERT INTO projects (key, main_branch, rule_profile_id) VALUES ('on-chosen', 'main', $1)
         RETURNING id",
    )
    .bind(chosen)
    .fetch_one(pool)
    .await
    .unwrap();
    // Rules named for what sets them: p = profile, s = project setting.
    for (profile, rule, enabled) in [
        (default, "p-off", false),
        (default, "p-on", true),
        (default, "p-off-s-on", false),
        (default, "p-on-s-off", true),
        (default, "p-off-s-off", false),
        (chosen, "c-off", false),
        (chosen, "c-off-s-on", false),
        (default, "c-off", true), // off in strict, on in the default: differs per project
    ] {
        sqlx::query(
            "INSERT INTO rule_profile_rules (profile_id, rule, enabled, changed_by)
             VALUES ($1, $2, $3, 'test')",
        )
        .bind(profile)
        .bind(rule)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    }
    for (project, rule, enabled) in [
        (on_default, "p-off-s-on", true),
        (on_default, "p-on-s-off", false),
        (on_default, "p-off-s-off", false),
        (on_default, "s-off", false),
        (on_default, "s-on", true),
        (on_chosen, "c-off-s-on", true),
        (on_chosen, "s-off", false),
    ] {
        sqlx::query(
            "INSERT INTO project_rule_settings (project_id, rule, enabled, changed_by)
             VALUES ($1, $2, $3, 'test')",
        )
        .bind(project)
        .bind(rule)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    }

    let rules = [
        "p-off",
        "p-on",
        "p-off-s-on",
        "p-on-s-off",
        "p-off-s-off",
        "c-off",
        "c-off-s-on",
        "s-off",
        "s-on",
        "unset",
    ];
    let mut off = Vec::new();
    for project in [on_default, on_chosen] {
        for rule in rules {
            let (by_function, in_view): (bool, bool) = sqlx::query_as(
                "SELECT rule_off($1, $2),
                        EXISTS (SELECT 1 FROM project_off_rules
                                WHERE project_id = $1 AND rule = $2)",
            )
            .bind(project)
            .bind(rule)
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(in_view, by_function, "project {project}, rule {rule}");
            if in_view {
                off.push((project, rule));
            }
        }
    }
    // And rule_off() itself still means what ADR-0016 and ADR-0018 say.
    assert_eq!(
        off,
        vec![
            (on_default, "p-off"),
            (on_default, "p-on-s-off"),
            (on_default, "p-off-s-off"),
            (on_default, "s-off"),
            (on_chosen, "c-off"),
            (on_chosen, "s-off"),
        ]
    );
    // The view has no other rows: nothing is off for a project it doesn't list.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM project_off_rules")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(rows, off.len() as i64);
}
