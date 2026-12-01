-- Each project's rules that are off, as a set: the same answer as
-- rule_off() (migration 0020) for every (project, rule), so a query joins
-- it once instead of calling the function for every issue. PostgreSQL
-- can't inline a SQL function whose body has subqueries, so each call ran
-- its three lookups: on a project with 20,000 issues that was most of
-- every page's time. rule_off() stays, for anything that asks about one
-- pair.
--
-- A project's own setting decides when it has one (even to turn a rule
-- back on); otherwise its profile's, or the default profile's, setting.
CREATE VIEW project_off_rules AS
    SELECT s.project_id, s.rule
    FROM project_rule_settings s
    WHERE NOT s.enabled
    UNION ALL
    SELECT p.id, r.rule
    FROM projects p
    JOIN rule_profile_rules r ON r.profile_id = coalesce(
        p.rule_profile_id, (SELECT d.id FROM rule_profiles d WHERE d.is_default))
    WHERE NOT r.enabled
      AND NOT EXISTS (SELECT 1 FROM project_rule_settings s
                      WHERE s.project_id = p.id AND s.rule = r.rule);
