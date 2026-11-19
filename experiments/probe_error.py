"""Experiment 5: empirical error of the threshold rule in the probe model.

For theta = 0.95 and each (gamma, delta) of Table II, simulate k probes at the
two hardest metrics mu = theta +/- gamma and report the error rate of the
rule [mu_hat >= theta] at the upper bound k_U (Theorem 3), and at the lower
bound k_L (Theorem 4) for comparison.

With probe times drawn independently and uniformly from the window, each
outcome is Bernoulli(mu) and the number of successes is Binomial(k, mu)
(Section IV-B), so the simulation samples the binomial directly. The
time-based simulator in zkcontract.services is cross-checked in the tests.

Usage: python experiments/probe_error.py [--trials-scale 1.0] [--seed 0]
"""
from __future__ import annotations

import argparse
import math

import numpy as np


def kl(p: float, q: float) -> float:
    return p * math.log(p / q) + (1 - p) * math.log((1 - p) / (1 - q))


def bounds(theta: float, gamma: float, delta: float) -> tuple[int, int]:
    k_lower = math.ceil(math.log(1 / (4 * delta)) / kl(theta + gamma, theta - gamma))
    k_upper = math.ceil(math.log(1 / delta)
                        / min(kl(theta, theta + gamma), kl(theta, theta - gamma)))
    return k_lower, k_upper


def error_rate(rng, k: int, theta: float, gamma: float, trials: int) -> tuple[float, float]:
    """(P[reject | mu = theta+gamma], P[accept | mu = theta-gamma]) estimates."""
    hi = rng.binomial(k, theta + gamma, size=trials)
    lo = rng.binomial(k, theta - gamma, size=trials)
    # Accept iff succ/k >= theta, evaluated exactly: succ * b >= a * k for theta = a/b.
    a, b = 19, 20
    assert abs(a / b - theta) < 1e-12
    false_reject = np.mean(hi * b < a * k)
    false_accept = np.mean(lo * b >= a * k)
    return float(false_reject), float(false_accept)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials-scale", type=float, default=1.0)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    rng = np.random.default_rng(args.seed)
    theta = 0.95
    print(f"{'gamma':>6} {'delta':>7} {'k_L':>6} {'k_U':>6} {'trials':>9} "
          f"{'err@k_U (rej, acc)':>24} {'err@k_L (rej, acc)':>24}")
    for gamma in (0.04, 0.02, 0.01, 0.005):
        for delta in (1e-3, 1e-6):
            k_l, k_u = bounds(theta, gamma, delta)
            trials = int((2e5 if delta >= 1e-3 else 2e7) * args.trials_scale)
            eu = error_rate(rng, k_u, theta, gamma, trials)
            el = error_rate(rng, k_l, theta, gamma, trials)
            print(f"{gamma:>6} {delta:>7.0e} {k_l:>6} {k_u:>6} {trials:>9} "
                  f"{eu[0]:>11.2e} {eu[1]:>11.2e}  {el[0]:>11.2e} {el[1]:>11.2e}")


if __name__ == "__main__":
    main()
