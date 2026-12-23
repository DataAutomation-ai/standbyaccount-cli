/**
 * The newest password for each database connection of a running job.
 *
 * Supabase's temporary login lasts 5 minutes, and renewing it changes the password. Connections
 * already open keep working; every new psql or pg_dump starts from the URL returned here, keyed
 * by the URL the job began with. In memory only: never in argv, files or logs.
 */
const live = new Map();

export const setCurrentDatabaseUrl = (original, current) => { live.set(original, current); };
export const currentDatabaseUrl = url => live.get(url) || url;
