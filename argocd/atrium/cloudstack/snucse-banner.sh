# shellcheck shell=sh
# The logo at an interactive login on a terminal, once for the shells under it.
# Some distributions source this file in every interactive shell, hence the test
# for a login shell; a shell other than bash and zsh comes here only at a login.
case $- in
  *i*)
    if [ -t 0 ] && [ -t 1 ] && [ -x /usr/local/bin/snucse-banner ] &&
      [ "${SNUCSE_BANNER:-}" != off ] && [ -z "${TMUX:-}${STY:-}" ] && [ ! -e "${HOME:-}/.hushlogin" ] &&
      if [ -n "${BASH_VERSION:-}" ]; then shopt -q login_shell
      elif [ -n "${ZSH_VERSION:-}" ]; then eval '[[ -o login ]]'
      fi
    then
      if [ "${SNUCSE_BANNER:-}" = static ]; then
        /usr/local/bin/snucse-banner --static
      else
        /usr/local/bin/snucse-banner
      fi
      export SNUCSE_BANNER=off
    fi
    ;;
esac
