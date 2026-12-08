-- +goose Up
-- Disclosure decides how much vulnerability detail HEXU writes to GitHub.
-- 'auto' keeps details out of public repositories and shows them in private
-- ones; 'confidential' and 'public' force one behavior.
ALTER TABLE github_automation_policies
    ADD COLUMN IF NOT EXISTS disclosure text NOT NULL DEFAULT 'auto'
        CHECK (disclosure IN ('auto', 'public', 'confidential'));

-- +goose Down
ALTER TABLE github_automation_policies DROP COLUMN IF EXISTS disclosure;
