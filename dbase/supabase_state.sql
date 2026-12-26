-- NEXUS AI — Shared Transactional Security State Schema for Supabase (PostgreSQL)
-- Run this script once in your Supabase project's SQL Editor.
--
-- Security model:
--   • Row Level Security (RLS) is ENABLED with ZERO anon/authenticated policies.
--   • All table & RPC permissions are revoked from PUBLIC, anon, and authenticated.
--   • Only your server-side Express / Netlify Function backend (using SUPABASE_SERVICE_ROLE_KEY)
--     can read or atomically update state via nexus_cas_state().
--   • Firebase Auth + Cloud Firestore continue to handle user logins, chats, memories, and projects.

CREATE TABLE IF NOT EXISTS public.nexus_security_state (
  store_key TEXT PRIMARY KEY CHECK (store_key ~ '^[a-z0-9_-]{1,64}$'),
  payload JSONB NOT NULL,
  version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.nexus_security_state ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.nexus_security_state FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.nexus_security_state TO service_role;

-- Atomic compare-and-swap (CAS) mutation function.
-- • When p_expected_version = 0: inserts only if the row does not exist yet.
-- • When p_expected_version > 0: updates only if the stored version matches p_expected_version.
-- Returns: { "ok": true, "version": <new_version> } on win,
--          { "ok": false, "version": <current_version> } on concurrent conflict.
CREATE OR REPLACE FUNCTION public.nexus_cas_state(
  p_store_key TEXT,
  p_expected_version BIGINT,
  p_payload JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_new_version BIGINT;
  v_current_version BIGINT;
BEGIN
  IF p_store_key IS NULL OR p_store_key !~ '^[a-z0-9_-]{1,64}$' THEN
    RAISE EXCEPTION 'invalid store_key';
  END IF;

  IF p_expected_version = 0 THEN
    INSERT INTO public.nexus_security_state (store_key, payload, version, updated_at)
    VALUES (p_store_key, p_payload, 1, now())
    ON CONFLICT (store_key) DO NOTHING
    RETURNING version INTO v_new_version;

    IF v_new_version IS NOT NULL THEN
      RETURN jsonb_build_object('ok', true, 'version', v_new_version);
    END IF;
  ELSE
    UPDATE public.nexus_security_state
    SET
      payload = p_payload,
      version = version + 1,
      updated_at = now()
    WHERE store_key = p_store_key
      AND version = p_expected_version
    RETURNING version INTO v_new_version;

    IF v_new_version IS NOT NULL THEN
      RETURN jsonb_build_object('ok', true, 'version', v_new_version);
    END IF;
  END IF;

  SELECT version INTO v_current_version
  FROM public.nexus_security_state
  WHERE store_key = p_store_key;

  RETURN jsonb_build_object('ok', false, 'version', COALESCE(v_current_version, 0));
END;
$$;

REVOKE ALL ON FUNCTION public.nexus_cas_state(TEXT, BIGINT, JSONB) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.nexus_cas_state(TEXT, BIGINT, JSONB) TO service_role;

-- Shared cross-instance fixed-window rate-limiting table & atomic RPC.
-- Enables consistent API rate limiting across multiple Express / Netlify Function instances.
CREATE TABLE IF NOT EXISTS public.nexus_rate_limits (
  bucket_key TEXT PRIMARY KEY CHECK (length(bucket_key) BETWEEN 1 AND 256),
  window_start TIMESTAMPTZ NOT NULL,
  hit_count INTEGER NOT NULL CHECK (hit_count >= 1),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.nexus_rate_limits ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.nexus_rate_limits FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.nexus_rate_limits TO service_role;

CREATE OR REPLACE FUNCTION public.nexus_check_rate_limit(
  p_bucket_key TEXT,
  p_max_requests INTEGER,
  p_window_ms BIGINT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now TIMESTAMPTZ := now();
  v_window INTERVAL;
  v_row public.nexus_rate_limits%ROWTYPE;
  v_retry_sec INTEGER;
BEGIN
  IF p_bucket_key IS NULL OR length(p_bucket_key) < 1 OR length(p_bucket_key) > 256 THEN
    RAISE EXCEPTION 'invalid bucket_key';
  END IF;
  IF p_max_requests IS NULL OR p_max_requests < 1 THEN
    RAISE EXCEPTION 'invalid max_requests';
  END IF;
  IF p_window_ms IS NULL OR p_window_ms < 1000 THEN
    RAISE EXCEPTION 'invalid window_ms';
  END IF;

  v_window := (p_window_ms || ' milliseconds')::interval;

  INSERT INTO public.nexus_rate_limits (bucket_key, window_start, hit_count, updated_at)
  VALUES (p_bucket_key, v_now, 1, v_now)
  ON CONFLICT (bucket_key) DO UPDATE
  SET
    window_start = CASE
      WHEN v_now - public.nexus_rate_limits.window_start >= v_window THEN v_now
      ELSE public.nexus_rate_limits.window_start
    END,
    hit_count = CASE
      WHEN v_now - public.nexus_rate_limits.window_start >= v_window THEN 1
      ELSE public.nexus_rate_limits.hit_count + 1
    END,
    updated_at = v_now
  RETURNING * INTO v_row;

  IF v_row.hit_count > p_max_requests THEN
    v_retry_sec := GREATEST(
      1,
      CEIL(EXTRACT(EPOCH FROM ((v_row.window_start + v_window) - v_now)))::INTEGER
    );
    RETURN jsonb_build_object(
      'allowed', false,
      'remaining', 0,
      'retry_after_sec', v_retry_sec
    );
  END IF;

  RETURN jsonb_build_object(
    'allowed', true,
    'remaining', GREATEST(0, p_max_requests - v_row.hit_count),
    'retry_after_sec', 0
  );
END;
$$;

REVOKE ALL ON FUNCTION public.nexus_check_rate_limit(TEXT, INTEGER, BIGINT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.nexus_check_rate_limit(TEXT, INTEGER, BIGINT) TO service_role;

