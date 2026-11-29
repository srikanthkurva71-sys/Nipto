-- Expose a service-role-only wrapper for the trusted media cleanup pass so a
-- scheduled Edge Function can reclaim expired unreferenced media assets.
-- Forward-only: earlier migrations are not modified.

create or replace function public.nipto_media_cleanup_worker()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
begin
  return private.nipto_media_cleanup(
    interval '7 days',
    interval '24 hours'
  );
end;
$$;

revoke all on function public.nipto_media_cleanup_worker() from public, anon, authenticated;
grant execute on function public.nipto_media_cleanup_worker() to service_role;
