#!/usr/bin/env bash
#
# merge-capture-files.sh
#
# Merges two capture files (e.g., pcap / pcapng) such that the last packet of one
# capture file (b.pcap) arrives N seconds before the first packet of another file (a.pcap),
# following the mergecap man page procedure.
#
# Reference from mergecap(1):
#   1. capinfos -aeS a.pcap b.pcap
#   2. time adjustment: adjustment = a_start - b_end - gap
#   3. editcap -t <adjustment> b.pcap b-shifted.pcap
#   4. mergecap -w <outfile> a.pcap b-shifted.pcap
#

set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [options] <a.pcap> <b.pcap> <output.pcap>

Arguments:
  a.pcap        First capture file (reference anchor / target start)
  b.pcap        Second capture file (file whose timestamps will be shifted)
  output.pcap   Merged output capture file

Options:
  -g, --gap SECONDS   Time gap in seconds between b.pcap's last packet and
                      a.pcap's first packet (default: 100)
  -k, --keep-shifted  Keep the intermediate shifted capture file
  -h, --help          Show this help message and exit

Description:
  Calculates the start time of a.pcap and the end time of b.pcap using capinfos,
  computes the necessary time shift:
      adjustment = (a.start - b.end - gap)
  shifts timestamps in b.pcap using editcap, and merges the files into output.pcap
  using mergecap.
EOF
}

GAP=100
KEEP_SHIFTED=false

# Parse options
while [[ $# -gt 0 ]]; do
    case "$1" in
        -g|--gap)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --gap requires a numeric value." >&2
                exit 1
            fi
            GAP="$2"
            shift 2
            ;;
        -k|--keep-shifted)
            KEEP_SHIFTED=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -ne 3 ]]; then
    echo "Error: Exactly 3 positional arguments are required." >&2
    usage >&2
    exit 1
fi

A_PCAP="$1"
B_PCAP="$2"
OUT_PCAP="$3"

# Validate requirements
for tool in capinfos editcap mergecap bc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: Required tool '$tool' is not installed or not in PATH." >&2
        exit 1
    fi
done

if [[ ! -f "$A_PCAP" ]]; then
    echo "Error: File '$A_PCAP' not found." >&2
    exit 1
fi

if [[ ! -f "$B_PCAP" ]]; then
    echo "Error: File '$B_PCAP' not found." >&2
    exit 1
fi

echo "==> Inspecting timestamps with capinfos..."
# Get start timestamp (earliest) of A_PCAP
A_START=$(capinfos -T -r -m -aeS "$A_PCAP" | awk -F',' '{print $2}')

# Get end timestamp (latest) of B_PCAP
B_END=$(capinfos -T -r -m -aeS "$B_PCAP" | awk -F',' '{print $3}')

if [[ -z "$A_START" || -z "$B_END" ]]; then
    echo "Error: Failed to extract timestamps using capinfos." >&2
    exit 1
fi

echo "    a.pcap start time: $A_START"
echo "    b.pcap end time:   $B_END"
echo "    Desired gap:       ${GAP}s"

# Calculate time adjustment: adjustment = A_START - B_END - GAP
ADJUSTMENT=$(echo "$A_START - $B_END - $GAP" | bc -l)

# Format to remove unnecessary trailing zeroes if decimal, or keep clean floating point representation
ADJUSTMENT=$(printf "%.9f" "$ADJUSTMENT" | sed -E 's/(\.[0-9]*[1-9])0+$/\1/; s/\.0+$//')

echo "    Time adjustment:   $ADJUSTMENT seconds"

# Determine shifted file path
if [[ "$KEEP_SHIFTED" == true ]]; then
    B_SHIFTED="${B_PCAP%.*}-shifted.${B_PCAP##*.}"
    if [[ "$B_SHIFTED" == "$B_PCAP" ]]; then
        B_SHIFTED="${B_PCAP}-shifted"
    fi
else
    TEMP_DIR=$(mktemp -d)
    B_SHIFTED="$TEMP_DIR/$(basename "${B_PCAP%.*}")-shifted.${B_PCAP##*.}"
    cleanup() {
        rm -rf "$TEMP_DIR"
    }
    trap cleanup EXIT
fi

echo "==> Shifting timestamps of '$B_PCAP' into '$B_SHIFTED' using editcap..."
editcap -t "$ADJUSTMENT" "$B_PCAP" "$B_SHIFTED"

echo "==> Merging '$A_PCAP' and '$B_SHIFTED' into '$OUT_PCAP' using mergecap..."
mergecap -w "$OUT_PCAP" "$A_PCAP" "$B_SHIFTED"

echo "==> Successfully created merged capture file: '$OUT_PCAP'"
if [[ "$KEEP_SHIFTED" == true ]]; then
    echo "    Retained shifted file: '$B_SHIFTED'"
fi
