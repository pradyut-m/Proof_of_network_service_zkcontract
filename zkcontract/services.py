"""Trace-level contracts for the three case studies (Sections III, IV, VIII).

Each service implements the chain of the paper:

    trace tau  --WF_T-->  admissible?  --M_T-->  evidence m  --Comp_p-->  circuit
         \\________________ Sat_C(tau) ________________/      [[phi_C]](m)

* ``wf(trace)``       -- well-formedness WF_T (Definition 2)
* ``sat(trace)``      -- Sat_C = WF_T and (A_C => G_C), computed directly on the
                         trace, independently of the evidence program
* ``measure(trace)``  -- deterministic measurement map M_T (Section IV)
* ``program``         -- evidence predicate phi_C in L (Section V)
* ``circuit``         -- Comp_p(phi_C), compiled once
* ``witness(trace)``  -- the unique witness Z*(M_T(trace))

Adequacy (Theorem 1) states that for admissible traces
``sat(trace) == circuit.accepts(measure(trace))``; the tests check this.

Timestamps and identifiers are non-negative integers (e.g. microseconds).
"""
from __future__ import annotations

import csv
import math
import random
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .compiler import BN254_R, Circuit, compile_program
from .contracts import Program, availability, forwarding, percentile

SEND, RECV, PROBE = "SEND", "RECV", "PROBE"


@dataclass(frozen=True)
class Event:
    kind: str
    id: int
    t: int
    ok: int | None = None  # PROBE outcome (1 = success); None otherwise


Trace = Sequence[Event]


class NotAdmissible(ValueError):
    """The trace is not in the admissible space T^{N,B} (WF_T fails)."""


# ------------------------------------------------------------ base class
@dataclass
class Service:
    B: int = 32                 # bit width of every integer field
    N: int = 10_000             # maximum trace length
    window: tuple[int, int] = (0, 2**32 - 1)  # W_C = [t0, t1)
    p: int = BN254_R
    _circuit: Circuit | None = field(default=None, init=False, repr=False)

    # subclasses implement: _wf_errors, assumption, guarantee, measure, program
    def wf_errors(self, trace: Trace) -> list[str]:
        errs: list[str] = []
        if len(trace) > self.N:
            errs.append(f"length {len(trace)} > N={self.N}")
        lim = 1 << self.B
        last = -1
        for i, e in enumerate(trace):
            if not (0 <= e.id < lim and 0 <= e.t < lim):
                errs.append(f"event {i}: field outside [0, 2^{self.B})")
            if e.t < last:
                errs.append(f"event {i}: timestamp decreases")
            last = max(last, e.t)
        errs += self._wf_errors(trace)
        return errs

    def wf(self, trace: Trace) -> bool:
        return not self.wf_errors(trace)

    def in_window(self, t: int) -> bool:
        return self.window[0] <= t < self.window[1]

    def sat(self, trace: Trace) -> bool:
        """Sat_C(tau) = WF_T(tau) and (A_C(tau) => G_C(tau, theta_C))."""
        if not self.wf(trace):
            return False
        return (not self.assumption(trace)) or self.guarantee(trace)

    def evidence(self, trace: Trace) -> dict[str, int]:
        if not self.wf(trace):
            raise NotAdmissible("; ".join(self.wf_errors(trace)[:3]))
        return self.measure(trace)

    @property
    def circuit(self) -> Circuit:
        if self._circuit is None:
            self._circuit = compile_program(self.program.formula, self.p)
        return self._circuit

    def accepts(self, trace: Trace) -> bool:
        """Does the compiled circuit accept the measured evidence?"""
        return self.circuit.accepts(self.evidence(trace))

    def witness(self, trace: Trace) -> list[int]:
        return self.circuit.witness(self.evidence(trace))

    # -- to override
    def _wf_errors(self, trace: Trace) -> list[str]:  # pragma: no cover
        raise NotImplementedError

    def assumption(self, trace: Trace) -> bool:  # pragma: no cover
        raise NotImplementedError

    def guarantee(self, trace: Trace) -> bool:  # pragma: no cover
        raise NotImplementedError

    def measure(self, trace: Trace) -> dict[str, int]:  # pragma: no cover
        raise NotImplementedError

    @property
    def program(self) -> Program:  # pragma: no cover
        raise NotImplementedError


def _packet_wf_errors(trace: Trace) -> list[str]:
    """Typing and identifier consistency for SEND/RECV traces."""
    errs: list[str] = []
    sent: set[int] = set()
    recv: set[int] = set()
    for i, e in enumerate(trace):
        if e.kind == SEND:
            if e.id in sent:
                errs.append(f"event {i}: packet {e.id} sent twice")
            sent.add(e.id)
        elif e.kind == RECV:
            if e.id not in sent:
                errs.append(f"event {i}: packet {e.id} received before/without send")
            if e.id in recv:
                errs.append(f"event {i}: packet {e.id} received twice")
            recv.add(e.id)
        else:
            errs.append(f"event {i}: kind {e.kind!r} not in {{SEND, RECV}}")
        if e.ok is not None:
            errs.append(f"event {i}: packet events carry no outcome")
    return errs


# ------------------------------------------------------- 1. forwarding
@dataclass
class ForwardingService(Service):
    """Example 1: if at most rho packets are sent in W, loss <= a/b.

    s(tau), r(tau) = numbers of SEND and RECV events with timestamp in W,
    exactly as in Example 1 of the paper. M_T(tau) = (s, r).
    """

    rho: int = 1000
    a: int = 1
    b: int = 100

    def _wf_errors(self, trace: Trace) -> list[str]:
        errs = _packet_wf_errors(trace)
        if self.N >= (1 << self.B):
            errs.append("N must be < 2^B so that counters fit in B bits")
        return errs

    def counts(self, trace: Trace) -> tuple[int, int]:
        s = sum(1 for e in trace if e.kind == SEND and self.in_window(e.t))
        r = sum(1 for e in trace if e.kind == RECV and self.in_window(e.t))
        return s, r

    def assumption(self, trace: Trace) -> bool:
        return self.counts(trace)[0] <= self.rho

    def guarantee(self, trace: Trace) -> bool:
        s, r = self.counts(trace)
        # r >= (1 - a/b) s  <=>  b r >= (b - a) s   (exact rational arithmetic)
        return self.b * r >= (self.b - self.a) * s

    def measure(self, trace: Trace) -> dict[str, int]:
        s, r = self.counts(trace)
        return {"s": s, "r": r}

    @property
    def program(self) -> Program:
        return forwarding(self.B, self.rho, self.a, self.b)


# --------------------------------------------- 2. percentile latency
@dataclass
class LatencyService(Service):
    """q-percentile one-way delay of packets sent in W is at most L (q = a/b).

    Samples are the packets whose SEND lies in W. The delay of a delivered
    packet is t_recv - t_send; a packet that is never delivered counts as an
    infinite delay, i.e. it always exceeds L. The guarantee also requires at
    least one sample (eq. (13)). There is no assumption (A_C = TRUE).

    M_T(tau) fills `slots` evidence slots: slot i holds (v_i = 1, l_i = delay)
    for the i-th sample, with lost packets encoded by the sentinel 2^B - 1,
    and (0, 0) for unused slots.
    """

    slots: int = 1024
    L: int = 10_000
    a: int = 19
    b: int = 20

    @property
    def sentinel(self) -> int:
        return (1 << self.B) - 1

    def _wf_errors(self, trace: Trace) -> list[str]:
        errs = _packet_wf_errors(trace)
        if not (0 <= self.L < self.sentinel):
            errs.append("L must lie in [0, 2^B - 1) so that losses exceed it")
        n = sum(1 for e in trace if e.kind == SEND and self.in_window(e.t))
        if n > self.slots:
            errs.append(f"{n} packets sent in W exceed {self.slots} evidence slots")
        return errs

    def delays(self, trace: Trace) -> list[float]:
        """One delay per packet sent in W, in send order; math.inf if lost."""
        send_t: dict[int, int] = {}
        order: list[int] = []
        recv_t: dict[int, int] = {}
        for e in trace:
            if e.kind == SEND:
                send_t[e.id] = e.t
                if self.in_window(e.t):
                    order.append(e.id)
            elif e.kind == RECV:
                recv_t[e.id] = e.t
        return [recv_t[i] - send_t[i] if i in recv_t else math.inf for i in order]

    def assumption(self, trace: Trace) -> bool:
        return True

    def guarantee(self, trace: Trace) -> bool:
        d = sorted(self.delays(trace))
        n = len(d)
        if n == 0:
            return False
        k = -(-self.a * n // self.b)  # ceil(q n) with q = a/b
        return d[k - 1] <= self.L

    def measure(self, trace: Trace) -> dict[str, int]:
        env: dict[str, int] = {}
        d = self.delays(trace)
        for i in range(self.slots):
            if i < len(d):
                env[f"v{i}"] = 1
                env[f"l{i}"] = self.sentinel if d[i] == math.inf else int(d[i])
            else:
                env[f"v{i}"] = 0
                env[f"l{i}"] = 0
        return env

    @property
    def program(self) -> Program:
        return percentile(self.slots, self.B, self.L, self.a, self.b)


# ------------------------------------------------------ 3. availability
@dataclass
class AvailabilityService(Service):
    """At least a fraction a/b of the k scheduled probes in W succeed.

    Trace: exactly k events PROBE(i, t, ok) with i = 0..k-1 in order and t in
    W. M_T(tau) = (y_0, ..., y_{k-1}) with y_i = ok_i.
    """

    k: int = 602
    a: int = 19
    b: int = 20

    def __post_init__(self) -> None:
        self.N = max(self.N, self.k)

    def _wf_errors(self, trace: Trace) -> list[str]:
        errs: list[str] = []
        if len(trace) != self.k:
            errs.append(f"schedule has {self.k} probes, trace has {len(trace)}")
        for i, e in enumerate(trace):
            if e.kind != PROBE:
                errs.append(f"event {i}: kind {e.kind!r} is not PROBE")
            if e.id != i:
                errs.append(f"event {i}: probe index {e.id} out of order")
            if e.ok not in (0, 1):
                errs.append(f"event {i}: outcome must be 0 or 1")
            if not self.in_window(e.t):
                errs.append(f"event {i}: probe outside the window")
        return errs

    def assumption(self, trace: Trace) -> bool:
        return True

    def guarantee(self, trace: Trace) -> bool:
        succ = sum(e.ok for e in trace)
        return self.b * succ >= self.a * self.k

    def measure(self, trace: Trace) -> dict[str, int]:
        return {f"y{i}": int(e.ok) for i, e in enumerate(trace)}

    @property
    def program(self) -> Program:
        return availability(self.k, self.a, self.b)


# ===================================================== trace generators
def packet_trace(rng: random.Random, n_packets: int, start: int = 0,
                 gap: int = 100, loss: float = 0.01,
                 delay=lambda rng: rng.randint(500, 5_000),
                 first_id: int = 0) -> list[Event]:
    """Synthetic SEND/RECV trace: one packet every `gap` time units.

    Each packet is lost with probability `loss`; otherwise it is received
    after `delay(rng)` time units. Events are sorted by time (SEND before
    RECV on ties), so the result is well-formed if fields fit in B bits.
    """
    evs: list[tuple[int, int, int, Event]] = []
    for j in range(n_packets):
        pid, ts = first_id + j, start + j * gap
        evs.append((ts, 0, pid, Event(SEND, pid, ts)))
        if rng.random() >= loss:
            tr = ts + int(delay(rng))
            evs.append((tr, 1, pid, Event(RECV, pid, tr)))
    evs.sort(key=lambda x: (x[0], x[1], x[2]))
    return [e for *_, e in evs]


def downtime_intervals(rng: random.Random, window: tuple[int, int],
                       mean_up: float, mean_down: float) -> list[tuple[int, int]]:
    """Alternating exponential up/down periods over the window."""
    t0, t1 = window
    out: list[tuple[int, int]] = []
    t, up = t0, True
    while t < t1:
        length = max(1, int(rng.expovariate(1.0 / (mean_up if up else mean_down))))
        if not up:
            out.append((t, min(t + length, t1)))
        t += length
        up = not up
    return out


def availability_of(down: Iterable[tuple[int, int]], window: tuple[int, int]) -> float:
    """mu(tau): fraction of the window during which the service is up."""
    t0, t1 = window
    d = sum(min(b, t1) - max(a, t0) for a, b in down if b > t0 and a < t1)
    return 1 - d / (t1 - t0)


def probe_trace(rng: random.Random, down: Sequence[tuple[int, int]],
                window: tuple[int, int], k: int) -> list[Event]:
    """k probes at independent uniform times in W (the probe model of Sec. IV-B).

    A probe succeeds iff the service is up at its time, so each outcome is
    Bernoulli(mu) and outcomes are independent (Theorems 3 and 4).
    """
    t0, t1 = window
    times = sorted(rng.randrange(t0, t1) for _ in range(k))
    out = []
    for i, t in enumerate(times):
        ok = 0 if any(a <= t < b for a, b in down) else 1
        out.append(Event(PROBE, i, t, ok))
    return out


# ============================================================== CSV I/O
def load_events_csv(path: str) -> list[Event]:
    """Read a trace from CSV with header `kind,id,t[,ok]` (e.g. ns-3 output)."""
    out: list[Event] = []
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            ok = row.get("ok")
            out.append(Event(row["kind"].strip().upper(), int(row["id"]),
                             int(row["t"]),
                             int(ok) if ok not in (None, "") else None))
    return out


def save_events_csv(trace: Trace, path: str) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "id", "t", "ok"])
        for e in trace:
            w.writerow([e.kind, e.id, e.t, "" if e.ok is None else e.ok])
