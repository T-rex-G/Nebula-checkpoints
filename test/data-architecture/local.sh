# Sourced by the shell programs of the data-architecture investigation: the local server, and nothing else.
# Sets P (psql against a named nv_da_* database, tuples only) and the helpers they share.
: "${NV_TEST_DATABASE_URL:?NV_TEST_DATABASE_URL is required: these programs run against a local PostgreSQL server}"
case "$NV_TEST_DATABASE_URL" in
  postgres://*@localhost[:/]*|postgresql://*@localhost[:/]*|postgres://*@127.0.0.1[:/]*|postgresql://*@127.0.0.1[:/]*) ;;
  *) echo "NV_TEST_DATABASE_URL must name a server on this machine" >&2; exit 2 ;;
esac
nv_da_url() { # nv_da_url <database>: the server's URL with that database
  case "$1" in nv_da_*) ;; *) echo "a database of these programs is named nv_da_*" >&2; exit 2 ;; esac
  printf '%s/%s' "${NV_TEST_DATABASE_URL%/*}" "$1"
}
nv_da_psql() { # nv_da_psql <database> <psql arguments...>
  local database=$1; shift
  psql "$(nv_da_url "$database")" -X -q -A -t -P pager=off "$@"
}
nv_da_admin() { psql "$NV_TEST_DATABASE_URL" -X -q -A -t -P pager=off "$@"; }
nv_da_seconds() { echo "$2 - $1" | bc | sed 's/^\./0./' | cut -c1-7; }
NV_DA_HOME=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
nv_da_large_tenant() { node -e "console.log(require('$NV_DA_HOME/local.js').identityOf(0))"; }
