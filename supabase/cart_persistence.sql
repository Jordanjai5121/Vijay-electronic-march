-- Vijay Electronics: optional cloud cart sync (cross-device).
-- Run once in Supabase SQL Editor (project qitfnjxzsacknyawovks).
-- Without this, cart still persists per user on the same device via localStorage.
alter table public.profiles
  add column if not exists cart jsonb not null default '{}'::jsonb;
-- Existing profiles RLS (own-row select/update) already covers this column.
