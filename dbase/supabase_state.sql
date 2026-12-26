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
