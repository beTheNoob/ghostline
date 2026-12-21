// Package capture records terminal commands. Shells append to a per-shell
// spool file using only shell builtins (no process is started per command),
// and the agent tails the spool, masks secrets and stores the commands.
package capture

import "strings"

// SpoolDir is where shells write. It is mode 1733 (like /tmp but not
// listable), and the agent trusts the file owner's uid, not the content.
const SpoolDir = "/var/lib/ghostline/spool"

// HookDir holds the installed hook scripts.
const HookDir = "/usr/local/lib/ghostline"

// Loader is the POSIX snippet placed in /etc/profile.d and the shell rc files.
const Loader = `# ghostline: command capture (remove with 'ghostline uninstall')
if [ -n "${BASH_VERSION:-}" ] && [ -r ` + HookDir + `/hook.bash ]; then . ` + HookDir + `/hook.bash;
elif [ -n "${ZSH_VERSION:-}" ] && [ -r ` + HookDir + `/hook.zsh ]; then . ` + HookDir + `/hook.zsh; fi
`

// BashHook records commands from interactive bash shells, including root
// shells opened with sudo -i or su, since those source the same rc files.
var BashHook = BashHookFor(SpoolDir)

// BashHookFor returns the bash hook writing to dir (tests use a temp dir).
func BashHookFor(dir string) string { return strings.ReplaceAll(bashHook, "@SPOOL@", dir) }

// ZshHookFor returns the zsh hook writing to dir.
func ZshHookFor(dir string) string { return strings.ReplaceAll(zshHook, "@SPOOL@", dir) }

const bashHook = `# Ghostline command capture for bash. Uses builtins only, except one
# 'history 1' per command, so it adds well under a millisecond.
if [[ $- == *i* && -z ${__GL_LOADED-} && -d @SPOOL@ && -w @SPOOL@ ]]; then
__GL_LOADED=1
__gl_file="@SPOOL@/${UID}.$$.${RANDOM}${RANDOM}"
( umask 077; : >> "$__gl_file" ) 2>/dev/null
if [[ -O $__gl_file ]]; then
  __gl_esc() { local s=$1; s=${s//\\/\\\\}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}; __gl_out=$s; }
  __gl_now() { if [[ -n ${EPOCHREALTIME-} ]]; then __gl_t=${EPOCHREALTIME/,/.}; else printf -v __gl_t '%(%s)T' -1; fi; }
  __gl_now
  __gl_esc "${SSH_CONNECTION-}"
  printf 'H\t%s\t%s\tbash\t%s\t%s\t%s\t%s\n' "$__gl_t" "$$" "${SSH_TTY-}" "$__gl_out" "${SUDO_USER-}" "${USER-}" >> "$__gl_file"
  __gl_armed= __gl_running= __gl_lastn=   # armed by the first prompt
  __gl_preexec() {
    [[ -n ${COMP_LINE-} || -z $__gl_armed ]] && return
    case $BASH_COMMAND in __gl_*) return;; esac
    __gl_armed=
    local h c n
    h=$(HISTTIMEFORMAT= builtin history 1 2>/dev/null)
    if [[ $h =~ ^[[:space:]]*([0-9]+)[*]?[[:space:]]+(.*)$ ]] && [[ ${BASH_REMATCH[1]} != "$__gl_lastn" ]]; then
      n=${BASH_REMATCH[1]}; c=${BASH_REMATCH[2]}; __gl_lastn=$n
    else
      c=$BASH_COMMAND   # history off or command ignored by HISTCONTROL
    fi
    __gl_now; __gl_esc "$c"; local cmd=$__gl_out; __gl_esc "$PWD"
    printf 'S\t%s\t%s\t%s\t%s\n' "$__gl_t" "$$" "$__gl_out" "$cmd" >> "$__gl_file"
    __gl_running=1
  }
  __gl_precmd() {
    local ec=$?
    if [[ -n $__gl_running ]]; then
      __gl_now; printf 'E\t%s\t%s\t%s\n' "$__gl_t" "$$" "$ec" >> "$__gl_file"; __gl_running=
    fi
    return $ec
  }
  __gl_arm() { __gl_armed=1; }
  trap '__gl_preexec' DEBUG
  PROMPT_COMMAND="__gl_precmd;${PROMPT_COMMAND:+${PROMPT_COMMAND%;};}__gl_arm"
fi
fi
`

// ZshHook records commands from interactive zsh shells.
var ZshHook = ZshHookFor(SpoolDir)

const zshHook = `# Ghostline command capture for zsh. Builtins only.
if [[ -o interactive && -z ${__GL_LOADED-} && -d @SPOOL@ && -w @SPOOL@ ]]; then
__GL_LOADED=1
zmodload zsh/datetime 2>/dev/null
__gl_file="@SPOOL@/${UID}.$$.${RANDOM}${RANDOM}"
( umask 077; : >> "$__gl_file" ) 2>/dev/null
if [[ -O $__gl_file ]]; then
  __gl_esc() { local s=$1; s=${s//\\/\\\\}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}; __gl_out=$s; }
  __gl_now() { if [[ -n ${EPOCHREALTIME-} ]]; then __gl_t=${EPOCHREALTIME/,/.}; else __gl_t=${EPOCHSECONDS:-0}; fi; }
  __gl_now
  __gl_esc "${SSH_CONNECTION-}"
  printf 'H\t%s\t%s\tzsh\t%s\t%s\t%s\t%s\n' "$__gl_t" "$$" "${SSH_TTY-}" "$__gl_out" "${SUDO_USER-}" "${USER-}" >> "$__gl_file"
  __gl_running=
  __gl_preexec() {
    __gl_now; __gl_esc "$1"; local cmd=$__gl_out; __gl_esc "$PWD"
    printf 'S\t%s\t%s\t%s\t%s\n' "$__gl_t" "$$" "$__gl_out" "$cmd" >> "$__gl_file"
    __gl_running=1
  }
  __gl_precmd() {
    local ec=$?
    if [[ -n $__gl_running ]]; then
      __gl_now; printf 'E\t%s\t%s\t%s\n' "$__gl_t" "$$" "$ec" >> "$__gl_file"; __gl_running=
    fi
  }
  autoload -Uz add-zsh-hook
  add-zsh-hook preexec __gl_preexec
  add-zsh-hook precmd __gl_precmd
fi
fi
`
