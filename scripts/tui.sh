#!/usr/bin/env bash
# -----------------------------------------------------------------------------
#  LatticeBridge TUI Library -- Terminal UI for impressive demos
#  PURE ASCII -- no Unicode box-drawing, works on any terminal.
#  Source this file:   source scripts/tui.sh
# -----------------------------------------------------------------------------

# -- Terminal detection ------------------------------------------------------
HAS_TPUT=false; command -v tput &>/dev/null && HAS_TPUT=true
COLUMNS=80; $HAS_TPUT && COLUMNS=$(tput cols 2>/dev/null || echo 80)

# -- Color support (ANSI escape codes -- safe everywhere) --------------------
C_RESET='\e[0m'; C_BOLD='\e[1m'; C_DIM='\e[2m'
C_RED='\e[31m'; C_GREEN='\e[32m'; C_YELLOW='\e[33m'
C_BLUE='\e[34m'; C_MAGENTA='\e[35m'; C_CYAN='\e[36m'; C_WHITE='\e[37m'
if $HAS_TPUT; then
  tput sgr0 &>/dev/null; C_RESET=$(tput sgr0 2>/dev/null || echo '\e[0m')
  C_BOLD=$(tput bold 2>/dev/null || echo '\e[1m')
  C_DIM=$(tput dim 2>/dev/null || echo '\e[2m')
  C_RED=$(tput setaf 1 2>/dev/null || echo '\e[31m')
  C_GREEN=$(tput setaf 2 2>/dev/null || echo '\e[32m')
  C_YELLOW=$(tput setaf 3 2>/dev/null || echo '\e[33m')
  C_BLUE=$(tput setaf 4 2>/dev/null || echo '\e[34m')
  C_MAGENTA=$(tput setaf 5 2>/dev/null || echo '\e[35m')
  C_CYAN=$(tput setaf 6 2>/dev/null || echo '\e[36m')
  C_WHITE=$(tput setaf 7 2>/dev/null || echo '\e[37m')
fi

# -- Box-drawing (pure ASCII) -----------------------------------------------
H="-"; V="|"; TL="+"; TR="+"; BL="+"; BR="+"; LT="+"; RT="+"
TEE="+"; BEE="+"; CROSS="+"
H2="="; V2="|"  # double-line variants

# -- Timing -----------------------------------------------------------------
TUI_START_EPOCH=$(date +%s 2>/dev/null || echo 0)
TUI_LAST_STEP=0

# -- Helper: repeat a character N times -------------------------------------
_repeat() { local c="${1:- }" n="${2:-40}"; printf '%*s' "$n" '' | tr ' ' "$c"; }

# ----------------------------------------------------------------------------
#  PUBLIC API
# ----------------------------------------------------------------------------

# -- tui_header "Title" ------------------------------------------------------
tui_header() {
  local title="${1:-}" sub="${2:-}"
  local w=$(( COLUMNS > 100 ? 100 : COLUMNS - 2 ))
  local line; line=$(_repeat "$H" "$w")
  echo ""
  echo -e "  ${C_CYAN}${C_BOLD}${TL}${line}${TR}${C_RESET}"
  echo -e "  ${C_CYAN}${C_BOLD}${V}${C_RESET}  ${C_WHITE}${C_BOLD}${title}${C_RESET}"
  [[ -n "$sub" ]] && echo -e "  ${C_CYAN}${C_BOLD}${V}${C_RESET}  ${C_DIM}${sub}${C_RESET}"
  echo -e "  ${C_CYAN}${C_BOLD}${BL}${line}${BR}${C_RESET}"
  echo ""
}

# -- tui_subheader ----------------------------------------------------------
tui_subheader() {
  local text="${1:-}"
  echo ""
  echo -e "  ${C_BOLD}${C_YELLOW}--- ${text} ${C_RESET}"
  echo ""
}

# -- tui_step N/M "Description" ----------------------------------------------
tui_step() {
  local num="${1}" total="${2}" desc="${3}"
  TUI_LAST_STEP="$num"
  echo -e "  ${C_BOLD}${C_BLUE}[${num}/${total}]${C_RESET} ${C_WHITE}${desc}${C_RESET}"
}

# -- tui_autobar "Label" SECONDS ---------------------------------------------
# Auto-advancing progress bar like [============>...........] 65%
tui_autobar() {
  local label="${1:-}" est="${2:-5}"
  local w=40
  for i in $(seq 1 100); do
    local filled=$(( i * w / 100 ))
    local rest=$(( w - filled ))
    local bar; bar=$(printf '%*s' "$filled" '' | tr ' ' '=')
    local spc; spc=$(printf '%*s' "$rest" '' | tr ' ' '.')
    printf "\r  ${C_BOLD}[${bar}${spc}]${C_RESET} ${C_GREEN}%3d%%${C_RESET} ${C_DIM}${label}${C_RESET}" "$i"
    sleep "$(echo "scale=3; $est / 100" | bc 2>/dev/null || echo 0.05)"
  done
  echo ""
}

# -- tui_spinner "Label" COMMAND --------------------------------------------
tui_spinner() {
  local label="${1:-}"; shift
  local spin=('|' '/' '-' '\' '|' '/' '-' '\' '|' '/')
  local i=0 pid
  "$@" &>/dev/null & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    printf "\r  ${C_CYAN}%s${C_RESET} ${C_DIM}%s${C_RESET}" "${spin[$i]}" "$label"
    i=$(( (i + 1) % 10 ))
    sleep 0.08
  done
  wait "$pid"
  local rc=$?
  if [[ $rc -eq 0 ]]; then
    printf "\r  ${C_GREEN}[OK]${C_RESET} ${C_DIM}%s${C_RESET}\n" "$label"
  else
    printf "\r  ${C_RED}[FAIL]${C_RESET} ${C_DIM}%s (exit=$rc)${C_RESET}\n" "$label"
  fi
  return $rc
}

# -- tui_ok / tui_info / tui_warn / tui_fail --------------------------------
tui_ok()   { echo -e "  ${C_GREEN}[OK]${C_RESET} ${*}"; }
tui_info() { echo -e "  ${C_CYAN}[..]${C_RESET} ${*}"; }
tui_warn() { echo -e "  ${C_YELLOW}[!!]${C_RESET} ${*}"; }
tui_fail() { echo -e "  ${C_RED}[FAIL]${C_RESET} ${*}"; }

# -- tui_result "Key" "Value" ------------------------------------------------
tui_result() {
  printf "  ${C_BOLD}%-30s${C_RESET} ${C_GREEN}%s${C_RESET}\n" "${1}:" "${2}"
}

# -- tui_hr ------------------------------------------------------------------
tui_hr() {
  local w=$(( COLUMNS > 60 ? 60 : COLUMNS - 2 ))
  echo "  ${C_DIM}$(_repeat '-' "$w")${C_RESET}"
}

# -- tui_timestamp / tui_elapsed --------------------------------------------
tui_timestamp() { echo -e "  ${C_DIM}$(date '+%H:%M:%S')${C_RESET}"; }
tui_elapsed() {
  local now=$(date +%s 2>/dev/null || echo 0)
  local elapsed=$(( now - TUI_START_EPOCH ))
  printf "  ${C_DIM}[%dm%02ds]${C_RESET}\n" "$((elapsed/60))" "$((elapsed%60))"
}

# -- tui_table "H1 H2 H3" "a1 b1 c1" ... ------------------------------------
tui_table() {
  local header_line="$1"; shift
  local -a headers=($header_line)
  local -a data=("$@")
  local num_cols=${#headers[@]}
  local -a col_widths=()
  local i
  for i in $(seq 0 $((num_cols - 1))); do col_widths[$i]=${#headers[$i]}; done
  for row in "${data[@]}"; do
    local -a vals=($row)
    for i in $(seq 0 $((num_cols - 1))); do
      local len=${#vals[$i]}
      [[ $len -gt ${col_widths[$i]:-0} ]] && col_widths[$i]=$len
    done
  done
  # Build separator
  local sep="+"
  for i in $(seq 0 $((num_cols - 1))); do
    sep+="$(_repeat '-' "${col_widths[$i]}")"
    [[ $i -lt $((num_cols - 1)) ]] && sep+="+"
  done
  sep+="+"
  # Top
  echo "  ${sep//-/${H}}"
  # Header
  echo -n "  |"
  for i in $(seq 0 $((num_cols - 1))); do
    printf " ${C_BOLD}%-${col_widths[$i]}s${C_RESET} |" "${headers[$i]}"
  done; echo ""
  echo "  $sep"
  # Data
  for row in "${data[@]}"; do
    local -a vals=($row)
    echo -n "  |"
    for i in $(seq 0 $((num_cols - 1))); do
      printf " ${C_GREEN}%-${col_widths[$i]}s${C_RESET} |" "${vals[$i]:-}"
    done; echo ""
  done
  # Bottom
  echo "  ${sep//-/${H}}"
}

# -- tui_section_start / tui_section_end ------------------------------------
tui_section_start() {
  local name="${1:-Section}" num="${2:-?}" total="${3:-?}"
  echo ""
  echo -e "  ${C_BOLD}${C_MAGENTA}+------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}${C_MAGENTA}|${C_RESET}  ${C_WHITE}${C_BOLD}STAGE ${num}/${total}: ${name}${C_RESET}"
  echo -e "  ${C_BOLD}${C_MAGENTA}+------------------------------------------+${C_RESET}"
  echo ""
}
tui_section_end() {
  local status="${1:-DONE}"
  local now=$(date +%s 2>/dev/null || echo 0)
  local elapsed=$(( now - TUI_START_EPOCH ))
  echo -e "  ${C_GREEN}${C_BOLD}[> $status${C_RESET} ${C_DIM}(${elapsed}s)${C_RESET}"
  echo ""
}

# -- tui_hero "Title" "Subtitle" --------------------------------------------
tui_hero() {
  local title="${1:-LatticeBridge}" subtitle="${2:-Post-Quantum zkBridge}"
  local w=74
  local line; line=$(_repeat '=' "$w")
  echo ""
  echo -e "  ${C_CYAN}${C_BOLD}+${line}+${C_RESET}"
  echo -e "  ${C_CYAN}${C_BOLD}|${C_RESET}  ${C_WHITE}${C_BOLD}${title}${C_RESET}"
  echo -e "  ${C_CYAN}${C_BOLD}|${C_RESET}  ${C_DIM}${subtitle}${C_RESET}"
  echo -e "  ${C_CYAN}${C_BOLD}+${line}+${C_RESET}"
  echo ""
}

# -- tui_crypto_profile -----------------------------------------------------
tui_crypto_profile() {
  echo ""
  echo -e "  ${C_BOLD}${C_CYAN}+--------------------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_WHITE}${C_BOLD}Post-Quantum Cryptography Profile${C_RESET}"
  echo -e "  ${C_BOLD}${C_CYAN}+--------------------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Field (Layer 1)     ${C_RESET}Mersenne-61  (2^61-1, p = 2305843009213693951)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Ring (Layer 2)      ${C_RESET}R_q = Z_q[X]/(X^d+1), q = 2^128-159"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Ring degree d       ${C_RESET}d in {512, 1024, 2048, 4096, 6144}"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Security            ${C_RESET}Module-SIS / Module-LWE (lattice)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Norm bound          ${C_RESET}||u||_2 < B_2  (capacity gate)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}PQ Signing           ${C_RESET}Dilithium3  (FIPS 204, NIST) - 3,293 B sig"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}                      ${C_RESET}SPHINCS+ 128s (FIPS 205, NIST) - 17,088 B sig"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Folding              ${C_RESET}NIFS (Nova-style IVC) via LatticeFold"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Proof system         ${C_RESET}GKR sumcheck + FRI commitment"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Arithmetization      ${C_RESET}R1CS -> CCS (customizable constraint)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Transcript           ${C_RESET}Fiat-Shamir transform (Poseidon hash)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Calldata (Dilithium) ${C_RESET}52,688 gas (EIP-2028)"
  echo -e "  ${C_BOLD}${C_CYAN}|${C_RESET}  ${C_DIM}Calldata (SPHINCS+)  ${C_RESET}273,408 gas (EIP-2028)"
  echo -e "  ${C_BOLD}${C_CYAN}+--------------------------------------------------------+${C_RESET}"
  echo ""
}

# -- tui_architecture_3layer ------------------------------------------------
tui_architecture_3layer() {
  echo ""
  echo -e "  ${C_BOLD}${C_CYAN}        LatticeBridge zkBridge Architecture${C_RESET}"
  echo ""
  echo -e "  ${C_BOLD}+-------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}|  LAYER 1:  GKR Sumcheck (deVirgo)          |${C_RESET}"
  echo -e "  ${C_BOLD}|  Mersenne-61 Field  .  FRI Commitment      |${C_RESET}"
  echo -e "  ${C_BOLD}|  ~17ms Prover  .  ~6KB Proof              |${C_RESET}"
  echo -e "  ${C_BOLD}|  57 -> 622 msgs/sec                        |${C_RESET}"
  echo -e "  ${C_BOLD}+-----------------------+--------------------+${C_RESET}"
  echo -e "  ${C_YELLOW}                        |  Proof + Public Output${C_RESET}"
  echo -e "  ${C_YELLOW}                        v${C_RESET}"
  echo -e "  ${C_BOLD}+-------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}|  LAYER 2:  LatticeFold NIFS (Module-SIS)   |${C_RESET}"
  echo -e "  ${C_BOLD}|  R_q = Z_q[X]/(X^d+1)  .  NIFS Folding   |${C_RESET}"
  echo -e "  ${C_BOLD}|  ~231ms Aggregation  .  ||u||_2 < B_2      |${C_RESET}"
  echo -e "  ${C_BOLD}|  SHA-256 Fingerprint Binding               |${C_RESET}"
  echo -e "  ${C_BOLD}+-----------------------+--------------------+${C_RESET}"
  echo -e "  ${C_YELLOW}                        |  Aggregated Proof Bundle${C_RESET}"
  echo -e "  ${C_YELLOW}                        v${C_RESET}"
  echo -e "  ${C_BOLD}+-------------------------------------------+${C_RESET}"
  echo -e "  ${C_BOLD}|  LAYER 3:  Gateway / PQ Signing / Bridge   |${C_RESET}"
  echo -e "  ${C_BOLD}|  Dilithium3 . SPHINCS+ 128s                |${C_RESET}"
  echo -e "  ${C_BOLD}|  Typed Artifacts . Fail-Closed              |${C_RESET}"
  echo -e "  ${C_BOLD}|  RPC :8080 . Bridge :8081                  |${C_RESET}"
  echo -e "  ${C_BOLD}+-------------------------------------------+${C_RESET}"
  echo ""
}

# -- tui_divider ------------------------------------------------------------
tui_divider() {
  echo -e "  ${C_DIM}${C_BOLD}--------------------------------------------${C_RESET}"
}

echo "tui.sh loaded - ${C_GREEN}[OK]${C_RESET}" >/dev/null