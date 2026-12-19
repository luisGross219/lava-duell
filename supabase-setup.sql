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
  if char_length(p_hash) < 8 or pg_column_size(p_save) > 60000 then return false; end if;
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
  if pg_column_size(p_save) > 60000 then return false; end if;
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

-- Rangliste: die 20 besten Spieler (nur Name, Siege, gesammelte Münzen und Endlos-Rekord).
-- p_sort = 'siege' (Standard) oder 'rekord'.
drop function if exists public.lb_rangliste();
create or replace function public.lb_rangliste(p_sort text default 'siege')
returns table(name text, siege int, muenzen int, rekord int) language sql security definer set search_path = public as $$
  with r as (
    select
      case when lower(trim(coalesce(k.spielstand->>'nm',''))) = k.name then left(trim(k.spielstand->>'nm'), 16) else k.name end as name,
      case when jsonb_typeof(k.spielstand->'wins') = 'number' then least(greatest((k.spielstand->>'wins')::numeric, 0), 1000000)::int else 0 end as siege,
      case when jsonb_typeof(k.spielstand->'earned') = 'number' then least(greatest((k.spielstand->>'earned')::numeric, 0), 1000000000)::int else 0 end as muenzen,
      case when jsonb_typeof(k.spielstand->'hs') = 'number' then least(greatest((k.spielstand->>'hs')::numeric, 0), 9999)::int else 0 end as rekord,
      k.erstellt
    from lb_konten k)
  select r.name, r.siege, r.muenzen, r.rekord from r
  order by case when p_sort = 'rekord' then r.rekord else r.siege end desc, r.muenzen desc, r.erstellt
  limit 20
$$;
revoke all on function public.lb_rangliste(text) from public;
grant execute on function public.lb_rangliste(text) to anon;

-- ===================== Freunde und Einladungen =====================
-- Freundschaft: "von" fragt "an". Erst wenn "an" annimmt, ist ok = true.
create table if not exists public.lb_freunde (
  von text not null references public.lb_konten(name) on delete cascade,
  an  text not null references public.lb_konten(name) on delete cascade,
  ok  boolean not null default false,
  erstellt timestamptz not null default now(),
  primary key (von, an),
  check (von <> an)
);
-- Einladung zu einem Online-Spiel: nur der 5-stellige Raum-Code, gilt 10 Minuten.
create table if not exists public.lb_einladungen (
  von  text not null references public.lb_konten(name) on delete cascade,
  an   text not null references public.lb_konten(name) on delete cascade,
  code text not null check (code ~ '^[0-9]{5}$'),
  erstellt timestamptz not null default now(),
  primary key (von, an)
);
alter table public.lb_freunde enable row level security;
alter table public.lb_einladungen enable row level security;
revoke all on public.lb_freunde, public.lb_einladungen from anon, authenticated;

-- Prüft Name + Code (mit Sperre nach 5 Fehlversuchen). Gibt den Kontonamen zurück oder null. Nur intern.
create or replace function public.lb_check(p_name text, p_hash text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare k lb_konten;
begin
  select * into k from lb_konten where name = lower(trim(p_name)) for update;
  if not found then return null; end if;
  if k.gesperrt_bis is not null and k.gesperrt_bis > now() then return null; end if;
  if k.code_hash <> crypt(p_hash, k.code_hash) then
    update lb_konten set
      fehler = case when k.fehler + 1 >= 5 then 0 else k.fehler + 1 end,
      gesperrt_bis = case when k.fehler + 1 >= 5 then now() + interval '1 minute' else null end
    where name = k.name;
    return null;
  end if;
  return k.name;
end $$;
revoke all on function public.lb_check(text, text) from public, anon, authenticated;

-- Freundschaftsanfrage schicken (oder eine Anfrage annehmen). Antwort: ok, angenommen, unbekannt, voll, fehler
create or replace function public.lb_freund_add(p_name text, p_hash text, p_freund text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare me text; f text := lower(trim(p_freund));
begin
  me := lb_check(p_name, p_hash);
  if me is null then return 'fehler'; end if;
  if f = me or not exists (select 1 from lb_konten where name = f) then return 'unbekannt'; end if;
  if exists (select 1 from lb_freunde where von = f and an = me) then
    update lb_freunde set ok = true where von = f and an = me;
    return 'angenommen';
  end if;
  if exists (select 1 from lb_freunde where von = me and an = f) then return 'ok'; end if;
  if (select count(*) from lb_freunde where von = me or an = me) >= 50 then return 'voll'; end if;
  insert into lb_freunde(von, an) values (me, f);
  return 'ok';
end $$;

-- Freund entfernen oder Anfrage ablehnen.
create or replace function public.lb_freund_weg(p_name text, p_hash text, p_freund text)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare me text; f text := lower(trim(p_freund));
begin
  me := lb_check(p_name, p_hash);
  if me is null then return false; end if;
  delete from lb_freunde where (von = me and an = f) or (von = f and an = me);
  delete from lb_einladungen where (von = me and an = f) or (von = f and an = me);
  return true;
end $$;

-- Meine Freunde: status = freund, anfrage (jemand fragt mich) oder wartet (ich habe gefragt).
create or replace function public.lb_freunde(p_name text, p_hash text)
returns table(name text, status text) language plpgsql security definer set search_path = public, extensions as $$
declare me text;
begin
  me := lb_check(p_name, p_hash);
  if me is null then return; end if;
  return query
    select
      case when lower(trim(coalesce(k.spielstand->>'nm',''))) = k.name then left(trim(k.spielstand->>'nm'), 16) else k.name end,
      case when f.ok then 'freund' when f.an = me then 'anfrage' else 'wartet' end
    from lb_freunde f
    join lb_konten k on k.name = case when f.von = me then f.an else f.von end
    where f.von = me or f.an = me
    order by 2, 1
    limit 100;
end $$;

-- Einen Freund zu meinem Online-Spiel einladen (nur echte Freunde).
create or replace function public.lb_einladen(p_name text, p_hash text, p_freund text, p_code text)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
declare me text; f text := lower(trim(p_freund));
begin
  me := lb_check(p_name, p_hash);
  if me is null or p_code !~ '^[0-9]{5}$' then return false; end if;
  if not exists (select 1 from lb_freunde where ok and ((von = me and an = f) or (von = f and an = me))) then return false; end if;
  insert into lb_einladungen(von, an, code) values (me, f, p_code)
    on conflict (von, an) do update set code = excluded.code, erstellt = now();
  return true;
end $$;

-- Meine Einladungen der letzten 10 Minuten.
create or replace function public.lb_einladungen(p_name text, p_hash text)
returns table(von text, code text) language plpgsql security definer set search_path = public, extensions as $$
declare me text;
begin
  me := lb_check(p_name, p_hash);
  if me is null then return; end if;
  delete from lb_einladungen e where e.erstellt < now() - interval '10 minutes';
  return query
    select
      case when lower(trim(coalesce(k.spielstand->>'nm',''))) = k.name then left(trim(k.spielstand->>'nm'), 16) else k.name end,
      e.code
    from lb_einladungen e join lb_konten k on k.name = e.von
    where e.an = me
    order by e.erstellt desc
    limit 5;
end $$;

revoke all on function public.lb_freund_add(text, text, text), public.lb_freund_weg(text, text, text), public.lb_freunde(text, text),
  public.lb_einladen(text, text, text, text), public.lb_einladungen(text, text) from public;
grant execute on function public.lb_freund_add(text, text, text), public.lb_freund_weg(text, text, text), public.lb_freunde(text, text),
  public.lb_einladen(text, text, text, text), public.lb_einladungen(text, text) to anon;
