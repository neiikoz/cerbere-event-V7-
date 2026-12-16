-- Noms choisis par chaque personne. À exécuter après 04_securite_chat.sql.
create table if not exists profiles(user_id uuid primary key, display_name text not null check (char_length(display_name) between 1 and 40), updated_at timestamptz default now());
alter table profiles enable row level security;

create or replace function shares_company(p_user uuid) returns boolean language sql stable security definer set search_path=public as $$
  select exists (select 1 from members a join members b on a.company_id=b.company_id where a.user_id=auth.uid() and b.user_id=p_user) $$;

drop policy if exists p_read on profiles; drop policy if exists p_ins on profiles; drop policy if exists p_upd on profiles;
create policy p_read on profiles for select using (user_id=auth.uid() or shares_company(user_id));
create policy p_ins on profiles for insert with check (user_id=auth.uid());
create policy p_upd on profiles for update using (user_id=auth.uid()) with check (user_id=auth.uid());
grant select, insert, update on profiles to authenticated;

drop function if exists list_members(uuid);
create function list_members(p_company uuid) returns table(user_id uuid, email text, role text, name text)
language plpgsql security definer set search_path=public,auth as $$
begin
  if my_role(p_company) is distinct from 'admin' then raise exception 'réservé aux admins'; end if;
  return query select m.user_id, u.email::text, m.role, coalesce(p.display_name, split_part(u.email::text,'@',1))
    from members m join auth.users u on u.id=m.user_id left join profiles p on p.user_id=m.user_id where m.company_id=p_company order by 4;
end $$;
revoke all on function list_members(uuid) from public, anon;
grant execute on function list_members(uuid) to authenticated;

drop function if exists team_names(uuid);
create function team_names(p_company uuid) returns table(user_id uuid, label text, role text)
language plpgsql security definer set search_path=public,auth as $$
begin
  if my_role(p_company) is null then raise exception 'non membre'; end if;
  return query select m.user_id, coalesce(p.display_name, split_part(u.email::text,'@',1)), m.role
    from members m join auth.users u on u.id=m.user_id left join profiles p on p.user_id=m.user_id where m.company_id=p_company;
end $$;
revoke all on function team_names(uuid) from public, anon;
grant execute on function team_names(uuid) to authenticated;

notify pgrst, 'reload schema';
