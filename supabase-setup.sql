-- Lavaburg: Spieler-Konten für alle Geräte (Supabase)
-- Einmal im Supabase "SQL Editor" einfügen und auf "Run" drücken.
-- Gespeichert wird nur: Spielername, Fingerabdruck des Geheimcodes (doppelt verschlüsselt), Spielstand.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.lb_konten (
  name       text primary key check (char_length(name) between 2 and 16),
  code_hash  text not null,
  spielstand jsonb not null default '{}'::jsonb,
  fehler     int not null default 0,
  gesperrt_bis timestamptz,
  erstellt   timestamptz not null default now(),
  geaendert  timestamptz not null default now()
);

-- Niemand darf die Tabelle direkt lesen oder schreiben, nur über die drei Funktionen unten.
alter table public.lb_konten enable row level security;
revoke all on public.lb_konten from anon, authenticated;

-- Neues Konto. Gibt false zurück, wenn der Name schon vergeben ist.
create or replace function public.lb_register(p_name text, p_hash text, p_save jsonb)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  if char_length(p_hash) < 8 or pg_column_size(p_save) > 20000 then return false; end if;
  insert into lb_konten(name, code_hash, spielstand)
  values (lower(trim(p_name)), crypt(p_hash, gen_salt('bf', 8)), p_save);
  return true;
exception when unique_violation then
  return false;
end $$;

-- Einloggen. Gibt den Spielstand zurück, null bei falschem Code, 'locked' nach zu vielen Fehlversuchen.
create or replace function public.lb_login(p_name text, p_hash text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare k lb_konten;
begin
  select * into k from lb_konten where name = lower(trim(p_name)) for update;
  if not found then return null; end if;
  if k.gesperrt_bis is not null and k.gesperrt_bis > now() then return to_jsonb('locked'::text); end if;
  if k.code_hash = crypt(p_hash, k.code_hash) then
    update lb_konten set fehler = 0, gesperrt_bis = null where name = k.name;
    return k.spielstand;
  end if;
  update lb_konten set
    fehler = case when k.fehler + 1 >= 5 then 0 else k.fehler + 1 end,
    gesperrt_bis = case when k.fehler + 1 >= 5 then now() + interval '1 minute' else null end
  where name = k.name;
  return null;
end $$;

-- Spielstand speichern (nur mit richtigem Code).
create or replace function public.lb_save(p_name text, p_hash text, p_save jsonb)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare k lb_konten;
begin
  if pg_column_size(p_save) > 20000 then return false; end if;
  select * into k from lb_konten where name = lower(trim(p_name)) for update;
  if not found then return false; end if;
  if k.gesperrt_bis is not null and k.gesperrt_bis > now() then return false; end if;
  if k.code_hash <> crypt(p_hash, k.code_hash) then
    update lb_konten set
      fehler = case when k.fehler + 1 >= 5 then 0 else k.fehler + 1 end,
      gesperrt_bis = case when k.fehler + 1 >= 5 then now() + interval '1 minute' else null end
    where name = k.name;
    return false;
  end if;
  update lb_konten set spielstand = p_save, geaendert = now() where name = k.name;
  return true;
end $$;

revoke all on function public.lb_register(text, text, jsonb), public.lb_login(text, text), public.lb_save(text, text, jsonb) from public;
grant execute on function public.lb_register(text, text, jsonb), public.lb_login(text, text), public.lb_save(text, text, jsonb) to anon;

-- Rangliste: die 20 besten Spieler (nur Name, Siege und gesammelte Münzen).
create or replace function public.lb_rangliste()
returns table(name text, siege int, muenzen int) language sql security definer set search_path = public as $$
  select
    case when lower(trim(coalesce(k.spielstand->>'nm',''))) = k.name then left(trim(k.spielstand->>'nm'), 16) else k.name end,
    case when jsonb_typeof(k.spielstand->'wins') = 'number' then least(greatest((k.spielstand->>'wins')::numeric, 0), 1000000)::int else 0 end,
    case when jsonb_typeof(k.spielstand->'earned') = 'number' then least(greatest((k.spielstand->>'earned')::numeric, 0), 1000000000)::int else 0 end
  from lb_konten k
  order by 2 desc, 3 desc, k.erstellt
  limit 20
$$;
revoke all on function public.lb_rangliste() from public;
grant execute on function public.lb_rangliste() to anon;
