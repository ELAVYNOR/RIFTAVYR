# Modified by Quiver contributors from the upstream Apache-2.0 source named in NOTICE.
"""Shell completions for the local Quiver Agent command."""

from __future__ import annotations

import sys

from ai_agent.engine.agent_engine.interface.terminal_text import sanitize_terminal_text

_ROOT_COMMANDS = ("view", "completions", "completion")


def run_completions(argv: list[str]) -> int:
    if argv and argv[0] == "--candidates":
        for candidate in completion_candidates(argv[1:]):
            sys.stdout.write(candidate + "\n")
        return 0
    if not argv or argv[0] in ("-h", "--help", "help"):
        sys.stdout.write(
            "Usage: quiver-agent completions <zsh|bash|fish>\n\n"
            "Enable tab completion for the current shell:\n"
            "  zsh:  source <(quiver-agent completions zsh)\n"
            "  bash: source <(quiver-agent completions bash)\n"
            "  fish: quiver-agent completions fish | source\n"
        )
        return 0
    shell = argv[0].lower()
    scripts = {"zsh": _zsh_script, "bash": _bash_script, "fish": _fish_script}
    generator = scripts.get(shell)
    if generator is None:
        sys.stderr.write(
            f"Unknown shell: {sanitize_terminal_text(shell)}. Choose zsh, bash, or fish.\n"
        )
        return 2
    sys.stdout.write(generator())
    return 0


def completion_candidates(words: list[str]) -> list[str]:
    if not words:
        return list(_ROOT_COMMANDS)
    prior, current = words[:-1], words[-1]
    if not prior:
        return [item for item in _ROOT_COMMANDS if item.startswith(current)]
    if prior[0] == "view":
        return []
    return [item for item in _ROOT_COMMANDS if item.startswith(current)] if not current else []



def _zsh_script() -> str:
    return r"""#compdef quiver_agent
_quiver_agent() {
  local -a candidates
  candidates=("${(@f)$($words[1] completions --candidates "${words[@]:2}")}")
  _describe 'quiver_agent' candidates
}
compdef _quiver_agent quiver_agent
"""


def _bash_script() -> str:
    return r"""_quiver_agent_completion() {
  local -a candidates
  local candidate
  while IFS= read -r candidate; do
    candidates+=("$candidate")
  done < <(quiver_agent completions --candidates "${COMP_WORDS[@]:1:$COMP_CWORD}")
  COMPREPLY=("${candidates[@]}")
  for candidate in "${COMPREPLY[@]}"; do
    if [[ $candidate == */ ]]; then
      if type compopt >/dev/null 2>&1; then
        compopt -o nospace
      fi
      break
    fi
  done
}
complete -F _quiver_agent_completion quiver_agent
"""


def _fish_script() -> str:
    return r"""function __quiver_agent_candidates
  set -l words (commandline -opc)
  set -e words[1]
  command quiver_agent completions --candidates $words (commandline -ct)
end
complete -c quiver_agent -f -a '(__quiver_agent_candidates)'
"""
