#!/usr/bin/env bash
# Re-verify the 65 scored Arm U cases with the folded gate-spec (D-079.1).
# No blanket override: ARMU_GATE_ALLOW_MANUAL is explicitly unset.
set -u
unset ARMU_GATE_ALLOW_MANUAL
cd "$HOME/armu-phase2/ops" || exit 2
set -a
. "$HOME/armu-phase2/lab.env"
. "$HOME/armu-phase2/armu-greenmail.env"
set +a
export ARMU_CLONE_ROOT="$HOME/armu-phase2"

OUT="$HOME/armu-phase2/verify-gate65/logs"
mkdir -p "$OUT"
: > "$HOME/armu-phase2/verify-gate65/summary.tsv"
printf 'token\trc\tsummary_line\n' >> "$HOME/armu-phase2/verify-gate65/summary.tsv"

TOKENS="bth j33 8r5 dkg vrs q7r tp8 bpv 8wr zm4 w33 w8p gc9 dnw 9j6 7fq ycj 3mk 8a9 e5d fpf m89 epb mcv 38d m3s 285 xem scm s7h 83x qv8 83w 76a 5tm 8am acb g6p a4g ctq w44 jt4 8t9 4ss 4ta ezf 2sv ay4 kwf xfw 3sd s75 v5c gqv mvz amh s8k 24w b5n 8xm sdt wvn 584 c4e nnc"

echo "ARMU_GATE_ALLOW_MANUAL=${ARMU_GATE_ALLOW_MANUAL-<unset>}" | tee "$HOME/armu-phase2/verify-gate65/env-check.txt"
echo "gate-spec sha256: $(sha256sum gate-spec.json | cut -d' ' -f1)" | tee -a "$HOME/armu-phase2/verify-gate65/env-check.txt"
echo "case-gate.sh sha256: $(sha256sum case-gate.sh | cut -d' ' -f1)" | tee -a "$HOME/armu-phase2/verify-gate65/env-check.txt"

n=0
for t in $TOKENS; do
  n=$((n+1))
  log="$OUT/$t.log"
  ./case-gate.sh "$t" gate > "$log" 2>&1
  rc=$?
  sum=$(grep -m1 'gate summary' "$log" | sed 's/^== //; s/ ==$//')
  [ -z "$sum" ] && sum=$(grep -m1 -E '^(GATE|BLOCK|== )' "$log" | head -1)
  printf '%s\t%s\t%s\n' "$t" "$rc" "$sum" >> "$HOME/armu-phase2/verify-gate65/summary.tsv"
  printf '[%2d/65] %-4s rc=%s %s\n' "$n" "$t" "$rc" "$sum"
done
echo "DONE"
