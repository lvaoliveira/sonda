-- The language of an issue's file, as the latest analysis that saw it read
-- it; null for a file that analysis doesn't list (one it didn't parse, such
-- as a lockfile). Ingest sets it with the issue. The issues API looked it
-- up in analysis_files for every issue, in every list, count and facet: on
-- 200,000 open issues that was 200,000 index lookups per query, seconds on
-- every page.
ALTER TABLE issues ADD COLUMN language text;
UPDATE issues i SET language = f.language
FROM analysis_files f
WHERE f.analysis_id = i.last_analysis_id AND f.path = i.path;
