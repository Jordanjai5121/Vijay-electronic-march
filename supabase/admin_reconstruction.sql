-- Vijay Electronics admin reconstruction: run once in Supabase SQL Editor
-- Project: qitfnjxzsacknyawovks
alter table public.profiles add column if not exists cart jsonb not null default '{}'::jsonb;
alter table public.orders add column if not exists courier_name text;
alter table public.orders add column if not exists tracking_id text;
alter table public.orders add column if not exists tracking_note text;
alter table public.orders add column if not exists estimated_delivery date;

-- Admin access helper policies (admin_users table already exists).
-- Safe to re-run.
do $$
declare t text;
begin
  foreach t in array array['products','categories','groups','offers','profiles','orders','order_items','payments','stock_movements']
  loop
    execute format('drop policy if exists "vijay_admin_all" on public.%I', t);
    execute format(
      'create policy "vijay_admin_all" on public.%I for all to authenticated using (exists (select 1 from public.admin_users a where a.id = auth.uid())) with check (exists (select 1 from public.admin_users a where a.id = auth.uid()))',
      t
    );
  end loop;
end $$;

-- Grant admin to a user (replace email, then run this line separately):
-- insert into public.admin_users(id) select id from auth.users where email='ADMIN_EMAIL_HERE' on conflict do nothing;
