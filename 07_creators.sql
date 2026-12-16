-- 07 : la création d'entreprise est réservée (futur abonnement).
-- Un nouveau compte n'a PAS le droit de créer une entreprise ; il est invité (06) par un admin.
create table if not exists creators(user_id uuid primary key references auth.users(id) on delete cascade, created_at timestamptz default now());
alter table creators enable row level security;
-- aucune policy : personne ne lit/écrit depuis l'application ; géré par SQL uniquement.

-- Les admins existants gardent le droit de créer une entreprise.
insert into creators(user_id) select distinct user_id from members where role='admin' on conflict do nothing;

create or replace function create_company(p_name text) returns uuid language plpgsql security definer set search_path=public as $$
declare c uuid;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  if not exists(select 1 from creators where user_id=auth.uid()) then raise exception 'La création d''entreprise sera disponible avec l''abonnement.'; end if;
  insert into companies(name) values (p_name) returning id into c;
  insert into members(company_id,user_id,role) values (c,auth.uid(),'admin');
  return c;
end $$;
revoke all on function create_company(text) from public, anon;
grant execute on function create_company(text) to authenticated;
notify pgrst, 'reload schema';
