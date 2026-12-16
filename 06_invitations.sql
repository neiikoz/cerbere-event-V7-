-- Invitations par e-mail : la personne rejoint l'entreprise automatiquement à sa première connexion.
-- À exécuter après 05_profiles.sql.
create table if not exists invites(company_id uuid not null references companies on delete cascade, email text not null,
  role text not null check (role in ('admin','benevole','securite')), created_by uuid default auth.uid(), ts timestamptz default now(),
  primary key (company_id, email));
alter table invites enable row level security;
drop policy if exists admin_all on invites;
create policy admin_all on invites for all using (my_role(company_id)='admin') with check (my_role(company_id)='admin');
grant select, insert, update, delete on invites to authenticated;

-- ajouter quelqu'un : compte existant = ajout direct, sinon invitation en attente
drop function if exists add_member(uuid,text,text);
create function add_member(p_company uuid, p_email text, p_role text) returns text language plpgsql security definer set search_path=public,auth as $$
declare u uuid; e text := lower(trim(p_email));
begin
  if my_role(p_company) is distinct from 'admin' then raise exception 'réservé aux admins'; end if;
  if p_role not in ('admin','benevole','securite') then raise exception 'rôle invalide'; end if;
  if e is null or position('@' in e) < 2 then raise exception 'e-mail invalide'; end if;
  select id into u from auth.users where lower(email)=e;
  if u is not null then
    insert into members(company_id,user_id,role) values (p_company,u,p_role) on conflict (company_id,user_id) do update set role=excluded.role;
    return 'ajouté';
  end if;
  insert into invites(company_id,email,role) values (p_company,e,p_role) on conflict (company_id,email) do update set role=excluded.role;
  return 'invitation';
end $$;
revoke all on function add_member(uuid,text,text) from public, anon;
grant execute on function add_member(uuid,text,text) to authenticated;

-- à la connexion : rejoint les entreprises qui ont invité cet e-mail
create or replace function claim_invites() returns int language plpgsql security definer set search_path=public,auth as $$
declare n int; e text;
begin
  if auth.uid() is null then return 0; end if;
  select lower(email) into e from auth.users where id=auth.uid();
  insert into members(company_id,user_id,role) select company_id, auth.uid(), role from invites where lower(email)=e on conflict (company_id,user_id) do nothing;
  get diagnostics n = row_count;
  delete from invites where lower(email)=e;
  return n;
end $$;
revoke all on function claim_invites() from public, anon;
grant execute on function claim_invites() to authenticated;

create or replace function list_invites(p_company uuid) returns table(email text, role text) language plpgsql security definer set search_path=public as $$
begin
  if my_role(p_company) is distinct from 'admin' then raise exception 'réservé aux admins'; end if;
  return query select i.email, i.role from invites i where i.company_id=p_company order by i.email;
end $$;
revoke all on function list_invites(uuid) from public, anon;
grant execute on function list_invites(uuid) to authenticated;

notify pgrst, 'reload schema';
