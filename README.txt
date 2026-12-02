nvdriver (nvidia_rs.ko) — Clean-Room MIT #![no_std] Rust Linux Kernel Driver for NVIDIA GPUs

See README.md for the current quick start, verified hardware benchmarks, module parameters,
and supported GPU matrix, and docs/PARITY_AND_UNLOCKS.md for the full 43-chip architecture
matrix and unlocked artificial restrictions.

Build & verify:
  make test                     # Rust workspace unit/oracle tests
  make check                    # Portable host fmt + clippy + unit + kernel-module-gate checks
  make modules                  # Build nvidia_rs.ko + kernel ABI/hardening gate
  sh tools/validate_all.sh      # Full validation suite
  ./install.sh                  # Build, sign (optional MOK), install, and configure udev/systemd

For maintainer binary/header oracles (requires 580.178.04 analysis tree):
  NV_RS_ANALYSIS_ROOT=/path/to/analysis-580.178.04 make check-maintainer
