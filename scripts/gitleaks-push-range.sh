#!/usr/bin/env bash
# push で入った commit の範囲を、gitleaks の --log-opts に渡す形で 1 行に出す。
#
# gitleaks-action は push の範囲を `--no-merges --first-parent` で渡すため、merge commit の
# 2 番目の親の側から入った commit を見ない。ここでは first-parent を付けずに範囲を作る。
#
# 使い方: gitleaks-push-range.sh <before> <after> <ref_name> [<ref_type>] [<default_branch>]
#   before         : push の前の tip（github.event.before）。新しい branch・tag では 0 が 40 個
#   after          : push の後の tip（github.sha）
#   ref_name       : push した ref の短い名前（github.ref_name）
#   ref_type       : branch か tag（github.ref_type）。既定は branch
#   default_branch : 既定の branch の名前（github.event.repository.default_branch）。既定は main
#
# 前提: 全履歴を取った clone（actions/checkout の fetch-depth: 0）で、origin の branch が
# refs/remotes/origin/* にあること。
set -euo pipefail

before="${1:?before が要る}"
after="${2:?after が要る}"
ref_name="${3:?ref_name が要る}"
ref_type="${4:-branch}"
default_branch="${5:-main}"
zero='0000000000000000000000000000000000000000'

# 前の tip が clone にあるとき（ふつうの push・前の tip が残る強制 push）は before..after。
if [[ "$before" != "$zero" ]] && git cat-file -e "${before}^{commit}" 2>/dev/null; then
  printf '%s..%s\n' "$before" "$after"
  exit 0
fi

# 新しい branch・tag、または強制 push で前の tip が clone に無いとき:
# 既定の branch からたどれない commit を見る。ほかの branch は除かない。同じ push で作られた
# branch（同じ commit を指す 2 本など）を互いに除くと、どちらの run もその commit を見なくなるため。
# 既定の branch 自身の push、または clone に既定の branch が無いときは after からたどれる全部を見る。
default_ref="refs/remotes/origin/$default_branch"
if [[ ! ("$ref_type" == "branch" && "$ref_name" == "$default_branch") ]] \
  && git rev-parse -q --verify "${default_ref}^{commit}" >/dev/null; then
  printf '%s --not %s\n' "$after" "$default_ref"
else
  printf '%s\n' "$after"
fi
