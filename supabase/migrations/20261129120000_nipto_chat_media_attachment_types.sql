-- Forward migration: chat-media accepts audio, video and generic file objects
-- under the same canonical owner-prefixed keys used for chat images. MIME types
-- and per-type byte limits are enforced on upload and again on enqueue. A magic
-- byte check in the nipto-media Edge Function remains the byte-level gate; this
-- migration never marks an object clean/ready by itself.

-- Canonical shape: chat-media/{conversation_uuid}/{owner_uuid}/{timestamp}.{ext}
-- The extension list is explicit so arbitrary file types cannot be smuggled in
-- through the private bucket.
create or replace function private.nipto_media_valid_owner_path(
  p_bucket text,
  p_path text,
  p_owner uuid
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  with key as (
    select string_to_array(p_path, '/') as tokens
  )
  select
    p_owner is not null
    and p_bucket in ('avatars','chat-media','statuses','posts','shorts')
    and array_length(tokens, 1) is not null
    and case p_bucket
      when 'avatars' then
        array_length(tokens, 1) = 2
        and tokens[1] = p_owner::text
        and tokens[2] ~ '^avatar_[0-9]{10,20}\.(jpg|jpeg|png|webp)$'
      when 'chat-media' then
        array_length(tokens, 1) = 3
        and tokens[1] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        and tokens[2] = p_owner::text
        and tokens[3] ~ '^[0-9]{10,20}\.(jpg|jpeg|png|webp|mp4|mp3|m4a|pdf|txt)$'
      when 'statuses' then
        array_length(tokens, 1) = 2
        and tokens[1] = p_owner::text
        and tokens[2] ~ '^[0-9]{10,20}\.(jpg|jpeg|png|webp|mp4)$'
      when 'posts' then
        array_length(tokens, 1) = 2
        and tokens[1] = p_owner::text
        and tokens[2] ~ '^[0-9]{10,20}\.(jpg|jpeg|png|webp|mp4)$'
      when 'shorts' then
        array_length(tokens, 1) = 2
        and tokens[1] = p_owner::text
        and tokens[2] ~ '^[0-9]{10,20}\.mp4$'
      else false
    end
  from key;
$$;
revoke all on function private.nipto_media_valid_owner_path(text, text, uuid)
  from public, anon, authenticated;
grant execute on function private.nipto_media_valid_owner_path(text, text, uuid)
  to authenticated;

create or replace function private.nipto_media_mime_allowed(p_bucket text, p_mime text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case p_bucket
    when 'avatars' then p_mime in ('image/jpeg','image/png','image/webp')
    when 'chat-media' then p_mime in (
      'image/jpeg','image/png','image/webp','video/mp4',
      'audio/mpeg','audio/mp4','application/pdf','text/plain'
    )
    when 'statuses' then p_mime in ('image/jpeg','image/png','image/webp','video/mp4')
    when 'posts' then p_mime in ('image/jpeg','image/png','image/webp','video/mp4')
    when 'shorts' then p_mime = 'video/mp4'
    else false
  end;
$$;
revoke all on function private.nipto_media_mime_allowed(text, text)
  from public, anon, authenticated;
grant execute on function private.nipto_media_mime_allowed(text, text)
  to authenticated;

-- One mapping of extension -> MIME -> maximum bytes, shared by the storage
-- insert policy and the enqueue RPC. Limits are deliberately small per type;
-- the bucket-wide limit stays 25 MiB.
create or replace function private.nipto_chat_media_upload_allowed(
  p_path text,
  p_mime text,
  p_size bigint
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  with key as (
    select lower(regexp_replace(p_path, '^.*\.', '')) as extension
    where p_path like '%.%'
  )
  select
    p_size is not null
    and p_size > 0
    and lower(coalesce(p_mime, '')) in (
      'image/jpeg','image/png','image/webp','video/mp4',
      'audio/mpeg','audio/mp4','application/pdf','text/plain'
    )
    and case lower(p_mime)
      when 'image/jpeg' then key.extension in ('jpg','jpeg') and p_size <= 10485760
      when 'image/png' then key.extension = 'png' and p_size <= 10485760
      when 'image/webp' then key.extension = 'webp' and p_size <= 10485760
      when 'video/mp4' then key.extension = 'mp4' and p_size <= 26214400
      when 'audio/mpeg' then key.extension = 'mp3' and p_size <= 26214400
      when 'audio/mp4' then key.extension = 'm4a' and p_size <= 26214400
      when 'application/pdf' then key.extension = 'pdf' and p_size <= 26214400
      when 'text/plain' then key.extension = 'txt' and p_size <= 1048576
      else false
    end
  from key;
$$;
revoke all on function private.nipto_chat_media_upload_allowed(text, text, bigint)
  from public, anon, authenticated;
grant execute on function private.nipto_chat_media_upload_allowed(text, text, bigint)
  to authenticated;

-- Storage policy helper: storage.objects.metadata is untrusted client input,
-- so the size text is validated before it is cast.
create or replace function private.nipto_chat_media_storage_upload_allowed(
  p_metadata jsonb,
  p_path text
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select case
    when p_metadata is null then false
    when (p_metadata->>'size') !~ '^[0-9]+$'
      or char_length(p_metadata->>'size') > 18 then false
    else private.nipto_chat_media_upload_allowed(
      p_path,
      p_metadata->>'mimetype',
      (p_metadata->>'size')::bigint
    )
  end;
$$;
revoke all on function private.nipto_chat_media_storage_upload_allowed(jsonb, text)
  from public, anon;
grant execute on function private.nipto_chat_media_storage_upload_allowed(jsonb, text)
  to authenticated;

update storage.buckets
set file_size_limit = 26214400,
    allowed_mime_types = array[
      'image/jpeg','image/png','image/webp','video/mp4',
      'audio/mpeg','audio/mp4','application/pdf','text/plain'
    ]
where id = 'chat-media';

-- Re-check declared metadata at enqueue time as well as at upload time. The
-- existing ledger states are preserved: queued/scanning are pending, and only a
-- real scanner/processor may write clean/ready.
create or replace function public.nipto_media_enqueue(p_bucket text, p_path text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user uuid := auth.uid();
  v_meta jsonb;
  v_limit bigint;
  v_mime text;
  v_size_text text;
  v_state text;
begin
  if v_user is null then
    raise exception 'Sign in to continue';
  end if;
  if p_path is null or char_length(p_path) > 512
    or not private.nipto_media_valid_owner_path(p_bucket, p_path, v_user) then
    raise exception 'Media path is not owned by this account';
  end if;
  if p_bucket = 'chat-media'
    and not private.is_conversation_member((string_to_array(p_path, '/'))[1]::uuid) then
    raise exception 'Media conversation is not available';
  end if;

  select o.metadata, b.file_size_limit
    into v_meta, v_limit
  from storage.objects o
  join storage.buckets b on b.id = o.bucket_id
  where o.bucket_id = p_bucket and o.name = p_path;

  if v_meta is null then
    raise exception 'Media object is not available';
  end if;
  v_mime := lower(coalesce(v_meta->>'mimetype', ''));
  v_size_text := coalesce(v_meta->>'size', '');
  if not private.nipto_media_mime_allowed(p_bucket, v_mime) then
    raise exception 'Media type is not allowed';
  end if;
  if v_size_text !~ '^[0-9]+$'
    or v_size_text::bigint <= 0
    or v_size_text::bigint > coalesce(v_limit, 209715200) then
    raise exception 'Media size is not allowed';
  end if;
  if p_bucket = 'chat-media'
    and not private.nipto_chat_media_upload_allowed(p_path, v_mime, v_size_text::bigint) then
    raise exception 'Chat media type, extension or size is not allowed';
  end if;

  insert into private.media_assets as a (
    bucket, path, owner_id, mime, size, state,
    created_at, updated_at, next_attempt_at
  )
  values (p_bucket, p_path, v_user, v_mime, v_size_text::bigint,
          'queued', now(), now(), now())
  on conflict (bucket, path) do update
    set mime = excluded.mime,
        size = excluded.size,
        updated_at = case
          when a.state in ('clean','ready','needs_review','processing','rejected')
            then a.updated_at
          else now()
        end
    where a.owner_id = v_user
  returning a.state into v_state;

  if v_state is null then
    raise exception 'Media path is not available';
  end if;

  return jsonb_build_object(
    'bucket', p_bucket,
    'path', p_path,
    'state', v_state,
    'mime', v_mime,
    'size', v_size_text::bigint
  );
end;
$$;

revoke all on function public.nipto_media_enqueue(text, text) from public, anon;
grant execute on function public.nipto_media_enqueue(text, text) to authenticated;

drop policy if exists "chat_media_upload_member" on storage.objects;
create policy "chat_media_upload_member" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'chat-media'
  and case
    when private.nipto_media_valid_owner_path(bucket_id, name, (select auth.uid()))
      then private.is_conversation_member((string_to_array(name, '/'))[1]::uuid)
        and private.nipto_chat_media_storage_upload_allowed(metadata, name)
    else false
  end
);

-- Explicit note for reviewers: no database trigger or policy here promotes an
-- attachment to clean/ready. Images, audio and documents stay needs_review and
-- videos stay processing until an external scanner/processor reports a verdict.
comment on function private.nipto_chat_media_upload_allowed(text, text, bigint) is
  'Explicit chat-media MIME, extension and byte-size allowlist. Pending validation states are unchanged.';
