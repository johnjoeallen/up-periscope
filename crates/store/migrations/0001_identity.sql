-- Identity and integrity model (P1§3-4). Analyses are keyed by immutable Git
-- revisions, never by branch name, and are enforced immutable by the database.

CREATE DOMAIN object_id AS text
    CHECK (VALUE ~ '^([0-9a-f]{40}|[0-9a-f]{64})$');

CREATE TABLE organisations (
    id         uuid PRIMARY KEY,
    slug       text NOT NULL UNIQUE,
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE repository_groups (
    id              uuid PRIMARY KEY,
    organisation_id uuid NOT NULL REFERENCES organisations (id),
    parent_id       uuid REFERENCES repository_groups (id),
    slug            text NOT NULL,
    name            text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organisation_id, slug)
);

-- Stable identity independent of name, URL or hosting provider.
CREATE TABLE repositories (
    id              uuid PRIMARY KEY,
    organisation_id uuid NOT NULL REFERENCES organisations (id),
    group_id        uuid REFERENCES repository_groups (id),
    name            text NOT NULL,
    clone_url       text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organisation_id, name)
);

-- Commits known to a repository. Referenced by analyses and never removed, so
-- deleting a branch cannot invalidate history.
CREATE TABLE commits (
    repository_id uuid NOT NULL REFERENCES repositories (id),
    sha           object_id NOT NULL,
    recorded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, sha)
);

-- Branches and tags: mutable pointers to immutable commits.
CREATE TABLE refs (
    repository_id uuid NOT NULL REFERENCES repositories (id),
    kind          text NOT NULL CHECK (kind IN ('branch', 'tag')),
    name          text NOT NULL,
    commit_sha    object_id NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, kind, name),
    FOREIGN KEY (repository_id, commit_sha) REFERENCES commits (repository_id, sha)
);

CREATE TABLE pull_requests (
    id            uuid PRIMARY KEY,
    repository_id uuid NOT NULL REFERENCES repositories (id),
    number        bigint NOT NULL,
    title         text NOT NULL,
    source_branch text NOT NULL,
    target_branch text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, number),
    UNIQUE (repository_id, id)
);

CREATE TABLE analyses (
    id                     uuid PRIMARY KEY,
    repository_id          uuid NOT NULL REFERENCES repositories (id),
    source_branch          text,
    source_commit          object_id NOT NULL,
    kind                   text NOT NULL CHECK (kind IN ('commit', 'pull_request')),
    pull_request_id        uuid,
    target_branch          text,
    target_commit          object_id,
    merge_base             object_id,
    prospective_merge_tree object_id,
    config_hash            text NOT NULL,
    gate_config_hash       text NOT NULL,
    status                 text NOT NULL DEFAULT 'requested'
        CHECK (status IN ('requested', 'running', 'completed', 'failed', 'cancelled')),
    completeness           jsonb NOT NULL DEFAULT '{"state": "unknown"}',
    requested_at           timestamptz NOT NULL DEFAULT now(),
    started_at             timestamptz,
    finished_at            timestamptz,
    FOREIGN KEY (repository_id, source_commit) REFERENCES commits (repository_id, sha),
    FOREIGN KEY (repository_id, target_commit) REFERENCES commits (repository_id, sha),
    FOREIGN KEY (repository_id, pull_request_id) REFERENCES pull_requests (repository_id, id),
    -- A pull-request analysis must pin the target and merge-base.
    CONSTRAINT pr_pins_target CHECK (
        kind <> 'pull_request'
        OR (target_branch IS NOT NULL AND target_commit IS NOT NULL AND merge_base IS NOT NULL)
    ),
    CONSTRAINT commit_has_no_target CHECK (
        kind <> 'commit'
        OR (target_branch IS NULL AND target_commit IS NULL AND merge_base IS NULL
            AND prospective_merge_tree IS NULL)
    ),
    CONSTRAINT completeness_state CHECK (
        completeness ->> 'state' IN ('unknown', 'complete', 'incomplete')
    ),
    -- Completeness must be established before an analysis can be completed.
    CONSTRAINT completed_has_completeness CHECK (
        status <> 'completed' OR completeness ->> 'state' IN ('complete', 'incomplete')
    )
);

CREATE INDEX analyses_by_commit ON analyses (repository_id, source_commit);
CREATE INDEX analyses_by_branch ON analyses (repository_id, source_branch, requested_at DESC);

-- Historical analyses must not be overwritten or removed (P1§3). Identity
-- columns never change; status only moves forward; terminal rows are frozen.
CREATE FUNCTION analyses_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'analyses are immutable: cannot delete %', OLD.id;
    END IF;

    IF (NEW.id, NEW.repository_id, NEW.source_branch, NEW.source_commit, NEW.kind,
        NEW.pull_request_id, NEW.target_branch, NEW.target_commit, NEW.merge_base,
        NEW.prospective_merge_tree, NEW.config_hash, NEW.gate_config_hash, NEW.requested_at)
       IS DISTINCT FROM
       (OLD.id, OLD.repository_id, OLD.source_branch, OLD.source_commit, OLD.kind,
        OLD.pull_request_id, OLD.target_branch, OLD.target_commit, OLD.merge_base,
        OLD.prospective_merge_tree, OLD.config_hash, OLD.gate_config_hash, OLD.requested_at)
    THEN
        RAISE EXCEPTION 'analyses are immutable: identity of % cannot change', OLD.id;
    END IF;

    IF OLD.status IN ('completed', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'analyses are immutable: % is already %', OLD.id, OLD.status;
    END IF;

    IF NEW.status <> OLD.status AND NOT (
        (OLD.status = 'requested' AND NEW.status IN ('running', 'failed', 'cancelled'))
        OR (OLD.status = 'running' AND NEW.status IN ('completed', 'failed', 'cancelled'))
    ) THEN
        RAISE EXCEPTION 'invalid analysis status transition % -> % for %',
            OLD.status, NEW.status, OLD.id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER analyses_guard BEFORE UPDATE OR DELETE ON analyses
    FOR EACH ROW EXECUTE FUNCTION analyses_guard();
