//! Minimal host for the spawn gate, used by tests and available to installs that prefer a
//! dedicated binary. Production hosts (`staged`, `stage`) dispatch the same mode themselves.

fn main() {
    stage_engine::spawn_gate::dispatch_if_gate_invocation();
    std::process::exit(2);
}
